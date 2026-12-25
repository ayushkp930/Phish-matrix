"""Keyless passive network enrichment: DoH (A/AAAA/MX/TXT SPF+DMARC/NS), crt.sh, RIPEstat ASN/BGP."""

from __future__ import annotations

import asyncio
import os
import re
import time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

import httpx

from app.config import METRICS
from app.engines.forensics import registrable_domain
from app.engines.provider_http import request_json
from app.security import is_ip_unsafe

CACHE_MAX = 512
DEFAULT_TTL = 600.0


class _TTLCache:
    def __init__(self, max_items: int = CACHE_MAX) -> None:
        self._max = max_items
        self._store: OrderedDict[str, tuple[float, dict]] = OrderedDict()

    def get(self, key: str) -> dict | None:
        entry = self._store.get(key)
        if not entry:
            METRICS.record_cache(hit=False)
            return None
        expires, value = entry
        if time.monotonic() >= expires:
            self._store.pop(key, None)
            METRICS.record_cache(hit=False)
            return None
        self._store.move_to_end(key)
        METRICS.record_cache(hit=True)
        return value

    def set(self, key: str, value: dict, ttl: float = DEFAULT_TTL) -> None:
        self._store[key] = (time.monotonic() + ttl, value)
        self._store.move_to_end(key)
        while len(self._store) > self._max:
            self._store.popitem(last=False)

    def clear(self) -> None:
        self._store.clear()


_CACHE = _TTLCache()
_LAST_CALL: dict[str, float] = {}


def clear_keyless_cache() -> None:
    _CACHE.clear()
    _LAST_CALL.clear()


async def _rate_limited_json(client: httpx.AsyncClient, host_key: str, endpoint: str, *, params=None, headers=None, min_interval: float = 0.05) -> tuple[int, dict | list]:
    now = time.monotonic()
    last = _LAST_CALL.get(host_key, 0.0)
    if now - last < min_interval:
        await asyncio.sleep(min_interval - (now - last))
    _LAST_CALL[host_key] = time.monotonic()
    expected = list if host_key == "crtsh" else dict
    for attempt in range(2):
        try:
            status, data = await request_json(client, "GET", endpoint, expected=expected, params=params or {}, headers=headers or {})
            if status in (429, 502, 503, 504) and attempt == 0:
                await asyncio.sleep(0.25)
                continue
            return status, data
        except (httpx.HTTPError, TimeoutError, ValueError):
            if attempt == 0:
                await asyncio.sleep(0.2)
                continue
            METRICS.record_provider_error(host_key)
            raise
    METRICS.record_provider_error(host_key)
    return 503, expected()


async def doh_lookup(client: httpx.AsyncClient, domain: str) -> dict:
    clean = domain.strip().lower().rstrip(".")
    if not clean:
        return {"status": "Not applicable"}
    try:
        ip_address(clean)
        return {"status": "Not applicable"}
    except ValueError:
        pass
    cache_key = f"doh:{clean}"
    cached = _CACHE.get(cache_key)
    if cached:
        return cached
    endpoint = os.getenv("PHISHMATRIX_DOH_URL", "https://cloudflare-dns.com/dns-query").strip()
    if not endpoint.startswith("https://"):
        endpoint = "https://cloudflare-dns.com/dns-query"

    async def q(name: str, rtype: str) -> list[dict]:
        endpoints = [endpoint]
        if endpoint != "https://dns.google/resolve":
            endpoints.append("https://dns.google/resolve")
        for ep in endpoints:
            try:
                status, data = await _rate_limited_json(
                    client, "doh", ep,
                    params={"name": name, "type": rtype},
                    headers={"Accept": "application/dns-json"},
                    min_interval=0.0,
                )
                if status == 200 and isinstance(data, dict) and isinstance(data.get("Answer"), list):
                    return [a for a in data["Answer"] if isinstance(a, dict)]
            except Exception:
                continue
        return []

    try:
        a_ans, aaaa_ans, mx_ans, txt_ans, ns_ans, dmarc_ans = await asyncio.gather(
            q(clean, "A"), q(clean, "AAAA"), q(clean, "MX"), q(clean, "TXT"), q(clean, "NS"), q(f"_dmarc.{clean}", "TXT")
        )
    except Exception:
        return {"status": "Unavailable", "ips": [], "ipv6": [], "mx_hosts": [], "nameservers": []}

    ips = []
    for row in a_ans:
        val = str(row.get("data", "")).strip()
        if not is_ip_unsafe(val) and val not in ips:
            ips.append(val)
    ipv6 = []
    for row in aaaa_ans:
        val = str(row.get("data", "")).strip()
        if not is_ip_unsafe(val) and val not in ipv6:
            ipv6.append(val)
    mx_hosts = []
    for row in mx_ans:
        raw_mx = str(row.get("data", "")).strip()
        if not raw_mx:
            continue
        host_part = raw_mx.split()[-1].rstrip(".").lower()
        if host_part and "." in host_part and host_part not in mx_hosts:
            mx_hosts.append(host_part)
    mx_hosts = mx_hosts[:6]
    nameservers = [str(row.get("data", "")).rstrip(".").lower() for row in ns_ans if row.get("data")][:6]
    txts = [str(row.get("data", "")).strip('"') for row in txt_ans if row.get("data")]
    spf = next((t for t in txts if t.lower().startswith("v=spf1")), None)
    spf_policy = None
    if spf:
        m = re.search(r"([~+\-?]all)\b", spf, re.I)
        spf_policy = m.group(1).lower() if m else "present"
    dmarc_txts = [str(row.get("data", "")).strip('"') for row in dmarc_ans if row.get("data")]
    dmarc = next((t for t in dmarc_txts if t.lower().startswith("v=dmarc1")), None)
    dmarc_policy = None
    if dmarc:
        m = re.search(r"\bp=([a-z]+)", dmarc, re.I)
        dmarc_policy = m.group(1).lower() if m else "present"

    result = {
        "status": "ok",
        "ips": ips[:6],
        "ipv6": ipv6[:4],
        "has_a": bool(ips or ipv6),
        "mx_hosts": mx_hosts,
        "has_mx": bool(mx_hosts),
        "nameservers": nameservers,
        "has_spf": bool(spf),
        "spf_policy": spf_policy,
        "has_dmarc": bool(dmarc),
        "dmarc_policy": dmarc_policy,
    }
    _CACHE.set(cache_key, result, ttl=300.0)
    return result


async def crtsh_lookup(client: httpx.AsyncClient, domain: str) -> dict:
    clean = domain.strip().lower().rstrip(".")
    try:
        ip_address(clean)
        return {"status": "Not applicable"}
    except ValueError:
        pass
    root = registrable_domain(clean) or clean
    cache_key = f"crtsh:{root}"
    cached = _CACHE.get(cache_key)
    if cached:
        return cached
    try:
        status, data = await _rate_limited_json(
            client, "crtsh", "https://crt.sh/",
            params={"q": f"%.{root}", "output": "json"},
        )
        if status != 200 or not isinstance(data, list):
            return {"status": "Unavailable" if status != 404 else "No record"}
    except Exception:
        return {"status": "Unavailable"}

    now = datetime.now(timezone.utc)
    seen_ids = set()
    issuers = set()
    recent = 0
    has_wildcard = False
    earliest = None
    for row in data[:250]:
        if not isinstance(row, dict):
            continue
        cid = row.get("id")
        if cid is not None:
            if cid in seen_ids:
                continue
            seen_ids.add(cid)
        issuer = str(row.get("issuer_name") or "").strip()
        if issuer:
            issuers.add(issuer[:80])
        cn = str(row.get("common_name") or "")
        if cn.startswith("*."):
            has_wildcard = True
        nb = str(row.get("not_before") or "")
        if nb:
            try:
                dt = datetime.fromisoformat(nb.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if now - dt <= timedelta(days=7):
                    recent += 1
                if earliest is None or dt < earliest:
                    earliest = dt
            except ValueError:
                pass
    result = {
        "status": "ok" if seen_ids else "No record",
        "certificate_count": len(seen_ids),
        "recent_cert_count": recent,
        "unique_issuers": len(issuers),
        "has_wildcard": has_wildcard,
        "first_cert_date": earliest.date().isoformat() if earliest else None,
    }
    _CACHE.set(cache_key, result, ttl=900.0)
    return result


async def asn_bgp_lookup(client: httpx.AsyncClient, ip: str | None) -> dict:
    if not ip:
        return {"status": "No IP"}
    if is_ip_unsafe(ip):
        return {"status": "Blocked non-public IP"}
    cache_key = f"asn:{ip}"
    cached = _CACHE.get(cache_key)
    if cached:
        return cached
    try:
        status, info = await _rate_limited_json(
            client, "stat.ripe.net",
            "https://stat.ripe.net/data/network-info/data.json",
            params={"resource": ip},
        )
        if status != 200 or not isinstance(info, dict):
            return {"status": "Unavailable"}
        data = info.get("data") or {}
        asns = data.get("asns") or []
        prefix = data.get("prefix")
        asn = f"AS{asns[0]}" if asns else None
        holder = None
        announced = None
        if asn:
            s2, ov = await _rate_limited_json(
                client, "stat.ripe.net",
                "https://stat.ripe.net/data/as-overview/data.json",
                params={"resource": asn},
            )
            if s2 == 200 and isinstance(ov, dict):
                ov_data = ov.get("data") or {}
                holder = str(ov_data.get("holder") or "")[:120] or None
                if isinstance(ov_data.get("announced"), bool):
                    announced = ov_data["announced"]
        result = {
            "status": "ok" if asn else "No record",
            "ip": ip,
            "asn": asn,
            "prefix": str(prefix)[:64] if prefix else None,
            "holder": holder,
            "announced": announced,
        }
        _CACHE.set(cache_key, result, ttl=1800.0)
        return result
    except Exception:
        return {"status": "Unavailable"}


async def _bounded_part(coro, fallback: dict, seconds: float) -> dict:
    try:
        async with asyncio.timeout(seconds):
            return await coro
    except Exception:
        return fallback


async def query_keyless_enrichment(client: httpx.AsyncClient, domain: str, ip: str | None, *, offline: bool = False) -> dict:
    if offline:
        return {
            "doh": {"status": "Offline"},
            "crtsh": {"status": "Offline"},
            "asn": {"status": "Offline"},
        }
    doh_res, crt_res = await asyncio.gather(
        _bounded_part(doh_lookup(client, domain), {"status": "Unavailable", "ips": [], "ipv6": [], "mx_hosts": [], "nameservers": []}, 3.5),
        _bounded_part(crtsh_lookup(client, domain), {"status": "Unavailable"}, 3.0),
    )
    resolved_ip = ip or (doh_res.get("ips") or [None])[0]
    asn_res = await _bounded_part(asn_bgp_lookup(client, resolved_ip), {"status": "Unavailable"}, 3.0)
    return {"doh": doh_res, "crtsh": crt_res, "asn": asn_res}
