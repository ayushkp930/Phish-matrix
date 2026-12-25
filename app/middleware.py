"""Bound resource use, enforce origin/CORS/token policy, and serve under a strict CSP."""

import asyncio
import hmac
import os
import time
from collections import OrderedDict, deque
from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse, Response

MAX_JSON_BYTES = 128 * 1024
MAX_CLIENTS = 4096
SCAN_POSTS = {
    "/api/v1/scan", "/api/v1/email-scan", "/api/v1/html-scan", "/api/v1/bulk-scan",
    "/email-scan", "/bulk-scan", "/cli", "/api/v1/hash-lookup",
    "/api/v1/whois", "/api/v1/virustotal", "/api/v1/ioc/sync", "/api/v1/artifact-scan",
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self'; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
    "form-action 'self'; object-src 'none'"
)


def _allowed_origins() -> set[str]:
    raw = os.getenv("PHISHMATRIX_CORS_ORIGINS", "")
    allowed = set()
    for item in raw.split(","):
        origin = item.strip().rstrip("/")
        if not origin or origin == "*":
            continue
        try:
            parts = urlsplit(origin)
            if parts.scheme in {"https", "http"} and parts.netloc and not parts.path and not parts.query and not parts.fragment:
                allowed.add(f"{parts.scheme}://{parts.netloc.lower()}")
        except ValueError:
            continue
    return allowed


class WorkbenchMiddleware:
    def __init__(self, app):
        self.app = app
        self.buckets: OrderedDict[str, deque] = OrderedDict()

    def permit(self, client: str, cost: int) -> bool:
        now = time.monotonic()
        bucket = self.buckets.pop(client, deque())
        while bucket and now - bucket[0] >= 60:
            bucket.popleft()
        self.buckets[client] = bucket
        if len(self.buckets) > MAX_CLIENTS:
            self.buckets.popitem(last=False)
        if len(bucket) + cost > 30:
            return False
        bucket.extend([now] * cost)
        return True

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        origin = (headers.get("origin") or "").rstrip("/")
        origin_norm = origin.lower()
        allowed = _allowed_origins()
        cors_match = origin_norm if origin_norm and origin_norm in allowed else None
        path = scope["path"].rstrip("/") or "/"
        method = scope["method"]

        async def send_secured(message):
            if message["type"] == "http.response.start":
                out = MutableHeaders(scope=message)
                out["Content-Security-Policy"] = CSP
                out["X-Content-Type-Options"] = "nosniff"
                out["X-Frame-Options"] = "DENY"
                out["Referrer-Policy"] = "no-referrer"
                out["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
                if cors_match:
                    out["Access-Control-Allow-Origin"] = origin
                    out["Vary"] = "Origin"
                if scope["scheme"] == "https":
                    out["Strict-Transport-Security"] = "max-age=31536000"
                if scope["path"].startswith("/api/") or path in SCAN_POSTS:
                    out["Cache-Control"] = "no-store"
            await send(message)

        async def deny(status, detail, extra_headers=None):
            await JSONResponse({"detail": detail}, status_code=status, headers=extra_headers)(scope, receive, send_secured)

        if method == "OPTIONS" and path in SCAN_POSTS:
            if cors_match:
                pre_headers = {
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Methods": "POST, OPTIONS",
                    "Access-Control-Allow-Headers": "Content-Type, Authorization",
                    "Access-Control-Max-Age": "600",
                    "Vary": "Origin",
                }
                await Response(status_code=204, headers=pre_headers)(scope, receive, send_secured)
                return
            await deny(403, "Cross-site preflight rejected.")
            return

        is_scan = path in SCAN_POSTS and (method == "POST" or path == "/cli" and method == "GET")
        if not is_scan:
            await self.app(scope, receive, send_secured)
            return

        if method != "POST" and not (path == "/cli" and method == "GET"):
            await self.app(scope, receive, send_secured)
            return

        is_cross_site = headers.get("sec-fetch-site") == "cross-site"
        same_host = False
        if origin:
            try:
                parts = urlsplit(origin)
                same_host = parts.netloc.lower() == headers.get("host", "").lower() and parts.scheme == scope["scheme"]
            except ValueError:
                await deny(403, "Cross-site scan requests are disabled.")
                return
        is_cross_origin = is_cross_site or (bool(origin) and not same_host)
        if is_cross_origin:
            if not cors_match:
                await deny(403, "Cross-site scan requests are disabled.")
                return
            token = os.getenv("PHISHMATRIX_API_TOKEN", "").strip()
            if token:
                auth = headers.get("authorization", "")
                supplied = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
                if not supplied or not hmac.compare_digest(supplied.encode("utf-8"), token.encode("utf-8")):
                    await deny(401, "Missing or invalid API token.", {"WWW-Authenticate": "Bearer"})
                    return

        key = scope["client"][0] if scope.get("client") else "unknown"
        if not self.permit(key, 8 if "bulk-scan" in path else 1):
            await deny(429, "Scan limit reached. Try again in one minute.", {"Retry-After": "60"})
            return
        if method != "POST":
            await self.app(scope, receive, send_secured)
            return

        if headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            await deny(415, "Send application/json.")
            return
        if headers.get("content-encoding", "identity").lower() != "identity":
            await deny(415, "Compressed request bodies are disabled.")
            return
        length = headers.get("content-length")
        if length is not None and (not length.isascii() or not length.isdecimal() or len(length) > 10):
            await deny(400, "Invalid Content-Length.")
            return
        if length is not None and int(length) > MAX_JSON_BYTES:
            await deny(413, "Request body exceeds 128 KiB.")
            return

        body = bytearray()
        try:
            async with asyncio.timeout(5):
                while True:
                    event = await receive()
                    if event["type"] == "http.disconnect":
                        return
                    chunk = event.get("body", b"")
                    if len(body) + len(chunk) > MAX_JSON_BYTES:
                        await deny(413, "Request body exceeds 128 KiB.")
                        return
                    body.extend(chunk)
                    if not event.get("more_body"):
                        break
        except TimeoutError:
            await deny(408, "Request body took too long.")
            return

        delivered = False

        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay, send_secured)
