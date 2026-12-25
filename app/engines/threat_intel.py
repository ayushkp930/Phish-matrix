"""Read-only lookups at fixed provider endpoints with opt-in VirusTotal URL sharing."""

import asyncio
import base64
import os
import re
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from urllib.parse import urlsplit, urlunsplit

import httpx

from app.engines.legacy_intel import additional_lookups
from app.engines.provider_http import bounded_lookup, failure, provider, request_json
from app.security import normalize_target

VT_FRESH_DAYS = 30
HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")


def vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _prepare_vt_url(url: str) -> tuple[str, bool]:
    parts = urlsplit(url)
    include_query = os.getenv("PHISHMATRIX_VT_URL_QUERY_SHARE") == "1"
    query = parts.query if include_query else ""
    sanitized = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, ""))
    return sanitized, bool(parts.query and not include_query)


def _extract_vt_metadata(attrs: dict, gui_kind: str, gui_id: str) -> dict:
    stats = attrs.get("last_analysis_stats") or attrs.get("stats") or {}
    malicious = max(0, int(stats.get("malicious", 0) or 0))
    suspicious = max(0, int(stats.get("suspicious", 0) or 0))
    harmless = max(0, int(stats.get("harmless", 0) or 0))
    undetected = max(0, int(stats.get("undetected", 0) or 0))
    total = sum(max(0, int(v or 0)) for v in stats.values() if isinstance(v, (int, float)) and not isinstance(v, bool))
    raw_date = attrs.get("last_analysis_date")
    last_iso = None
    fresh = False
    if isinstance(raw_date, (int, float)) and not isinstance(raw_date, bool) and raw_date > 0:
        try:
            dt = datetime.fromtimestamp(raw_date, tz=timezone.utc)
            now = datetime.now(timezone.utc)
            last_iso = dt.isoformat()
            fresh = timedelta(0) <= (now - dt) <= timedelta(days=VT_FRESH_DAYS)
        except (OSError, OverflowError, ValueError):
            pass
    categories_raw = attrs.get("categories")
    categories = []
    if isinstance(categories_raw, dict):
        categories = sorted({str(v)[:48] for v in categories_raw.values() if isinstance(v, str) and v.strip()})[:5]
    rep = attrs.get("reputation")
    meta = {
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "total_engines": total,
        "reputation": int(rep) if isinstance(rep, (int, float)) and not isinstance(rep, bool) else None,
        "categories": categories,
        "last_analysis_date": last_iso,
        "fresh": fresh,
        "permalink": f"https://www.virustotal.com/gui/{gui_kind}/{gui_id}",
    }
    return meta


def _vt_url_verdict(meta: dict) -> str:
    if meta["malicious"] >= 2:
        return "Match"
    if meta["malicious"] == 1 or meta["suspicious"] >= 2:
        return "Weak signal · scored"
    if meta["suspicious"] == 1:
        return "Weak signal"
    if meta["total_engines"] > 0:
        return "No match" if meta["fresh"] else "Stale no match"
    return "No record"


async def virustotal(client: httpx.AsyncClient, domain: str, is_ip: bool) -> dict:
    key = os.getenv("VT_API_KEY", "").strip()
    scope = "ip" if is_ip else "domain"
    if not key:
        return provider("Not configured", scope=scope)
    if os.getenv("PHISHMATRIX_VT_SHARE") != "1":
        return provider("Sharing disabled", scope=scope)
    kind = "ip_addresses" if is_ip else "domains"
    gui_kind = "ip-address" if is_ip else "domain"
    status = 0
    try:
        status, data = await request_json(
            client, "GET", f"https://www.virustotal.com/api/v3/{kind}/{domain}", headers={"x-apikey": key}
        )
        if status == 404:
            return provider("No record", scope=scope)
        if status == 200:
            attrs = data["data"]["attributes"]
            meta = _extract_vt_metadata(attrs, gui_kind, domain)
            if meta["malicious"] >= 3:
                verdict = "Match"
            elif meta["malicious"] >= 1 or meta["suspicious"] >= 2:
                verdict = "Weak signal · scored" if not is_ip else "Weak signal"
            elif meta["suspicious"] == 1:
                verdict = "Weak signal"
            elif meta["total_engines"] > 0:
                verdict = "No match" if meta["fresh"] else "Stale no match"
            else:
                verdict = "No record"
            return provider(verdict, scope=scope, **meta)
    except (httpx.HTTPError, TimeoutError, KeyError, TypeError, ValueError, AttributeError):
        pass
    return provider(failure(status), scope=scope)


async def _submit_and_poll_url(client: httpx.AsyncClient, key: str, target_url: str, uid: str, query_excluded: bool) -> dict:
    status = 0
    try:
        status, submitted = await request_json(
            client, "POST", "https://www.virustotal.com/api/v3/urls",
            headers={"x-apikey": key}, data={"url": target_url},
        )
        if status != 200:
            return provider(failure(status), scope="url", submitted=False, query_excluded=query_excluded)
        analysis_id = str(submitted["data"]["id"])
        if not re.fullmatch(r"[A-Za-z0-9._:=-]{4,200}", analysis_id):
            return provider("Unavailable", scope="url", submitted=True, query_excluded=query_excluded)
        for attempt in range(2):
            if attempt > 0:
                await asyncio.sleep(0.4)
            poll_status, analysis = await request_json(
                client, "GET", f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                headers={"x-apikey": key},
            )
            if poll_status != 200:
                break
            attrs = analysis["data"]["attributes"]
            if attrs.get("status") == "completed":
                meta = _extract_vt_metadata(attrs, "url", uid)
                meta["fresh"] = True
                meta["last_analysis_date"] = meta["last_analysis_date"] or datetime.now(timezone.utc).isoformat()
                return provider(_vt_url_verdict(meta), scope="url", submitted=True, query_excluded=query_excluded, **meta)
        return provider("Submitted · pending", scope="url", submitted=True, query_excluded=query_excluded,
                        permalink=f"https://www.virustotal.com/gui/url/{uid}")
    except (httpx.HTTPError, TimeoutError, KeyError, TypeError, ValueError, AttributeError):
        return provider(failure(status), scope="url", submitted=True, query_excluded=query_excluded)


async def virustotal_url(client: httpx.AsyncClient, url: str) -> dict:
    key = os.getenv("VT_API_KEY", "").strip()
    if not key:
        return provider("Not configured", scope="url")
    if os.getenv("PHISHMATRIX_VT_SHARE") != "1":
        return provider("Sharing disabled", scope="url")
    target_url, query_excluded = _prepare_vt_url(url)
    uid = vt_url_id(target_url)
    status = 0
    try:
        status, data = await request_json(
            client, "GET", f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": key}
        )
        if status == 404:
            if os.getenv("PHISHMATRIX_VT_SUBMIT") == "1":
                return await _submit_and_poll_url(client, key, target_url, uid, query_excluded)
            return provider("No record", scope="url", query_excluded=query_excluded,
                            permalink=f"https://www.virustotal.com/gui/url/{uid}")
        if status == 200:
            meta = _extract_vt_metadata(data["data"]["attributes"], "url", uid)
            return provider(_vt_url_verdict(meta), scope="url", submitted=False, query_excluded=query_excluded, **meta)
    except (httpx.HTTPError, TimeoutError, KeyError, TypeError, ValueError, AttributeError):
        pass
    return provider(failure(status), scope="url", query_excluded=query_excluded)


async def virustotal_file(client: httpx.AsyncClient, digest: str) -> dict:
    digest = (digest or "").strip().lower()
    if not HASH_RE.fullmatch(digest):
        return provider("Invalid hash", scope="hash")
    key = os.getenv("VT_API_KEY", "").strip()
    if not key:
        return provider("Not configured", scope="hash")
    if os.getenv("PHISHMATRIX_VT_SHARE") != "1":
        return provider("Sharing disabled", scope="hash")
    status = 0
    try:
        status, data = await request_json(
            client, "GET", f"https://www.virustotal.com/api/v3/files/{digest}", headers={"x-apikey": key}
        )
        if status == 404:
            return provider("No record", scope="hash", permalink=f"https://www.virustotal.com/gui/file/{digest}")
        if status == 200:
            meta = _extract_vt_metadata(data["data"]["attributes"], "file", digest)
            if meta["malicious"] >= 5:
                verdict = "Confirmed"
            elif meta["malicious"] >= 2:
                verdict = "Match"
            elif meta["malicious"] == 1 or meta["suspicious"] >= 2:
                verdict = "Weak signal · scored"
            elif meta["suspicious"] == 1:
                verdict = "Weak signal"
            elif meta["total_engines"] > 0:
                verdict = "No match" if meta["fresh"] else "Stale no match"
            else:
                verdict = "No record"
            return provider(verdict, scope="hash", **meta)
    except (httpx.HTTPError, TimeoutError, KeyError, TypeError, ValueError, AttributeError):
        pass
    return provider(failure(status), scope="hash")


async def virustotal_lookup(client: httpx.AsyncClient, indicator: str, kind: str = "auto") -> dict:
    raw = (indicator or "").strip()
    chosen = (kind or "auto").lower()
    if chosen == "hash" or (chosen == "auto" and HASH_RE.fullmatch(raw.lower())):
        return await virustotal_file(client, raw)
    target = normalize_target(raw, resolve=False)
    if chosen == "url" or (chosen == "auto" and raw.lower().startswith(("http://", "https://", "hxxp://", "hxxps://"))):
        return await virustotal_url(client, target["url"])
    try:
        ip_address(target["domain"])
        is_ip = True
    except ValueError:
        is_ip = False
    if chosen == "ip":
        if not is_ip:
            raise ValueError("Expected an IP address.")
        return await virustotal(client, target["domain"], True)
    return await virustotal(client, target["domain"], is_ip)


async def abuseipdb(client: httpx.AsyncClient, ip: str | None) -> dict:
    key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not ip or not key:
        return provider("No IP" if not ip else "Not configured", scope="ip")
    status = 0
    try:
        status, data = await request_json(
            client, "GET", "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key}, params={"ipAddress": ip, "maxAgeInDays": 30},
        )
        if status == 200 and data["data"]["ipAddress"] == ip:
            score = min(100, max(0, int(data["data"]["abuseConfidenceScore"])))
            return provider("Match" if score >= 50 else "No match", scope="ip", confidence_score=score)
    except (httpx.HTTPError, TimeoutError, KeyError, TypeError, ValueError):
        pass
    return provider(failure(status), scope="ip")


async def threatfox(client: httpx.AsyncClient, indicator: str, scope: str) -> dict:
    key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
    if not key:
        return provider("Not configured", scope=scope)
    status = 0
    try:
        status, data = await request_json(
            client, "POST", "https://threatfox-api.abuse.ch/api/v1/",
            headers={"Auth-Key": key}, json={"query": "search_ioc", "search_term": indicator, "exact_match": True},
        )
        if status == 200 and data.get("query_status") == "no_result":
            return provider("No match", scope=scope)
        if status == 200 and data.get("query_status") == "ok":
            rows = data.get("data")
            if isinstance(rows, list):
                expected = {"domain": {"domain"}, "ip": {"ip:port", "ip"}}[scope]
                exact = any(
                    isinstance(row, dict) and row.get("ioc_type") in expected and
                    str(row.get("ioc", "")).rstrip(".").lower() == indicator
                    for row in rows[:100]
                )
                return provider("Match" if exact else "No match", scope=scope)
    except (httpx.HTTPError, TimeoutError, TypeError, ValueError):
        pass
    return provider(failure(status), scope=scope)


async def urlhaus(client: httpx.AsyncClient, indicator: str, scope: str) -> dict:
    key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
    if not key:
        return provider("Not configured", scope=scope)
    status = 0
    try:
        status, data = await request_json(
            client, "POST", "https://urlhaus-api.abuse.ch/v1/host/",
            headers={"Auth-Key": key}, data={"host": indicator},
        )
        if status == 200 and data.get("query_status") == "no_results":
            return provider("No match", scope=scope)
        if status == 200 and data.get("query_status") == "ok" and data.get("host") == indicator:
            active = any(isinstance(item, dict) and item.get("url_status") == "online" for item in (data.get("urls") or [])[:200])
            return provider("Match" if active else "No active match", scope=scope)
    except (httpx.HTTPError, TimeoutError, KeyError, TypeError, ValueError):
        pass
    return provider(failure(status), scope=scope)


async def urlhaus_url(client: httpx.AsyncClient, url: str) -> dict:
    key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
    if not key:
        return provider("Not configured", scope="url")
    if os.getenv("PHISHMATRIX_URLHAUS_PATH_SHARE") != "1":
        return provider("Sharing disabled", scope="url")
    if "?" in url:
        return provider("Query kept local", scope="url")
    status = 0
    try:
        status, data = await request_json(
            client, "POST", "https://urlhaus-api.abuse.ch/v1/url/",
            headers={"Auth-Key": key}, data={"url": url},
        )
        if status == 200 and data.get("query_status") == "no_results":
            return provider("No match", scope="url")
        if status == 200 and data.get("query_status") == "ok" and data.get("url") == url:
            activity = data.get("url_status")
            if activity in {"online", "offline", "unknown"}:
                return provider("Match" if activity == "online" else "No active match", scope="url")
    except (httpx.HTTPError, TimeoutError, TypeError, ValueError):
        pass
    return provider(failure(status), scope="url")


async def query_all_threat_feeds(client: httpx.AsyncClient, url: str, domain: str, ip: str | None) -> dict:
    try:
        ip_address(domain)
        scope = "ip"
    except ValueError:
        scope = "domain"
    jobs = {
        "virustotal": (virustotal(client, domain, scope == "ip"), scope),
        "virustotal_url": (virustotal_url(client, url), "url"),
        "abuseipdb": (abuseipdb(client, ip), "ip"),
        "threatfox": (threatfox(client, domain, scope), scope),
        "urlhaus": (urlhaus(client, domain, scope), scope),
        "urlhaus_url": (urlhaus_url(client, url), "url"),
    }
    isolated = [bounded_lookup(job, provider("Unavailable", scope=kind)) for job, kind in jobs.values()]
    extended = bounded_lookup(additional_lookups(client, url, domain, ip, scope),
                              {"extended": provider("Unavailable", scope=scope)}, seconds=5.5)
    *core, extra = await asyncio.gather(*isolated, extended)
    return {**dict(zip(jobs, core, strict=True)), **extra}
