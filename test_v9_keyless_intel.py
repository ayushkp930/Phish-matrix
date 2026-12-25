import asyncio

import httpx
import pytest


def test_doh_resolves_records_and_blocks_private_ips():
    from app.engines.keyless_intel import doh_lookup

    responses = {
        "A": {"Answer": [{"type": 1, "data": "93.184.216.34"}, {"type": 1, "data": "127.0.0.1"}]},
        "AAAA": {"Answer": [{"type": 28, "data": "2606:2800:220:1:248:1893:25c8:1946"}]},
        "MX": {"Answer": [{"type": 15, "data": "10 mail.example.com."}]},
        "TXT": {"Answer": [{"type": 16, "data": '"v=spf1 include:_spf.example.com -all"'}]},
        "NS": {"Answer": [{"type": 2, "data": "ns1.example.com."}]},
        "DMARC": {"Answer": [{"type": 16, "data": '"v=DMARC1; p=reject;"'}]},
    }

    def handler(request):
        name = request.url.params["name"]
        rtype = request.url.params["type"]
        if name.startswith("_dmarc."):
            return httpx.Response(200, json=responses["DMARC"])
        return httpx.Response(200, json=responses.get(rtype, {"Answer": []}))

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await doh_lookup(client, "example.com")

    res = asyncio.run(go())
    assert res["status"] == "ok"
    assert res["ips"] == ["93.184.216.34"]  # loopback blocked
    assert res["ipv6"] == ["2606:2800:220:1:248:1893:25c8:1946"]
    assert res["has_mx"] is True
    assert res["has_spf"] is True and res["spf_policy"] == "-all"
    assert res["has_dmarc"] is True and res["dmarc_policy"] == "reject"
    assert "ns1.example.com" in res["nameservers"]


def test_crtsh_and_asn_bgp_enrichment_with_caching():
    from app.engines.keyless_intel import asn_bgp_lookup, crtsh_lookup, clear_keyless_cache
    from datetime import datetime, timedelta, timezone

    clear_keyless_cache()
    calls = {"crt": 0, "asn": 0}
    recent = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S")

    def handler(request):
        if request.url.host == "crt.sh":
            calls["crt"] += 1
            return httpx.Response(200, json=[
                {"id": 1, "issuer_name": "C=US, O=Let's Encrypt", "not_before": recent, "common_name": "*.example.org"},
                {"id": 2, "issuer_name": "C=US, O=Let's Encrypt", "not_before": recent, "common_name": "login.example.org"},
            ])
        if request.url.host == "stat.ripe.net":
            calls["asn"] += 1
            if "network-info" in request.url.path:
                return httpx.Response(200, json={"data": {"asns": ["15169"], "prefix": "8.8.8.0/24"}})
            if "as-overview" in request.url.path:
                return httpx.Response(200, json={"data": {"holder": "GOOGLE - Google LLC", "announced": True}})
        return httpx.Response(404)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            c1 = await crtsh_lookup(client, "example.org")
            c2 = await crtsh_lookup(client, "example.org")
            a1 = await asn_bgp_lookup(client, "8.8.8.8")
            a2 = await asn_bgp_lookup(client, "8.8.8.8")
            return c1, c2, a1, a2

    c1, c2, a1, a2 = asyncio.run(go())
    assert c1["certificate_count"] == 2
    assert c1["recent_cert_count"] == 2
    assert c1["has_wildcard"] is True
    assert c2 == c1 and calls["crt"] == 1  # cached
    assert a1["asn"] == "AS15169"
    assert a1["prefix"] == "8.8.8.0/24"
    assert "GOOGLE" in a1["holder"]
    assert a2 == a1 and calls["asn"] == 2  # network-info + as-overview fetched once


def test_keyless_enrichment_offline_fallback():
    from app.engines.keyless_intel import query_keyless_enrichment

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: pytest.fail("no network in offline"))) as client:
            return await query_keyless_enrichment(client, "example.com", None, offline=True)

    res = asyncio.run(go())
    assert res["doh"]["status"] == "Offline"
    assert res["crtsh"]["status"] == "Offline"
    assert res["asn"]["status"] == "Offline"


def test_crtsh_502_does_not_break_doh_or_asn_and_filters_null_mx():
    from app.engines.keyless_intel import clear_keyless_cache, query_keyless_enrichment

    clear_keyless_cache()

    def handler(request):
        if request.url.host == "crt.sh":
            return httpx.Response(502)
        if request.url.host == "cloudflare-dns.com":
            rtype = request.url.params["type"]
            if rtype == "A":
                return httpx.Response(200, json={"Answer": [{"type": 1, "data": "104.20.23.154"}]})
            if rtype == "MX":
                return httpx.Response(200, json={"Answer": [{"type": 15, "data": "0 ."}]})
            return httpx.Response(200, json={"Answer": []})
        if request.url.host == "stat.ripe.net":
            if "network-info" in request.url.path:
                return httpx.Response(200, json={"data": {"asns": ["13335"], "prefix": "104.20.0.0/20"}})
            return httpx.Response(200, json={"data": {"holder": "CLOUDFLARENET", "announced": True}})
        return httpx.Response(404)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await query_keyless_enrichment(client, "nullmx.example", None, offline=False)

    res = asyncio.run(go())
    assert res["crtsh"]["status"] == "Unavailable"
    assert res["doh"]["status"] == "ok"
    assert res["doh"]["mx_hosts"] == []
    assert res["doh"]["has_mx"] is False
    assert res["asn"]["status"] == "ok"
    assert res["asn"]["asn"] == "AS13335"
