import asyncio
from datetime import datetime, timedelta, timezone
from itertools import count

import httpx
from fastapi.testclient import TestClient

from app.engines import forensics
from app.engines.threat_intel import virustotal, virustotal_file
from app.main import app
from app.orchestrator import enrich_email_links

CLIENTS = count(500)


def make_client():
    return TestClient(app, client=(f"revfix-{next(CLIENTS)}", 50000))


def test_non_ascii_bearer_token_returns_401_not_500(monkeypatch):
    monkeypatch.setenv("PHISHMATRIX_CORS_ORIGINS", "https://ayushkp930.github.io")
    monkeypatch.setenv("PHISHMATRIX_API_TOKEN", "secret-ascii")
    with make_client() as client:
        res = client.post(
            "/api/v1/html-scan",
            json={"html": "<p>ok</p>"},
            headers={
                "Origin": "https://ayushkp930.github.io",
                "Sec-Fetch-Site": "cross-site",
                "Authorization": b"Bearer \xc3\xa9\xc3\xa9",
            },
        )
    assert res.status_code == 401


def test_unauthenticated_cross_origin_does_not_drain_rate_limit(monkeypatch):
    monkeypatch.setenv("PHISHMATRIX_CORS_ORIGINS", "https://ayushkp930.github.io")
    monkeypatch.setenv("PHISHMATRIX_API_TOKEN", "secret-tok")
    with make_client() as client:
        for _ in range(32):
            bad = client.post(
                "/api/v1/html-scan",
                json={"html": "<p>x</p>"},
                headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
            )
            assert bad.status_code == 403
        ok = client.post("/api/v1/html-scan", json={"html": "<p>legit</p>"})
        assert ok.status_code == 200


def test_get_cli_enforces_cross_origin_auth(monkeypatch):
    monkeypatch.setenv("PHISHMATRIX_CORS_ORIGINS", "https://ayushkp930.github.io")
    monkeypatch.setenv("PHISHMATRIX_API_TOKEN", "secret-tok")
    with make_client() as client:
        res = client.get(
            "/cli?url=https://github.com/",
            headers={"Origin": "https://ayushkp930.github.io", "Sec-Fetch-Site": "cross-site"},
        )
        assert res.status_code == 401


def test_trusted_registry_base_blocks_hex_ipv4_and_home_suffix():
    assert not forensics.trusted_registry_base("https://0x7f.0.0.1/")
    assert not forensics.trusted_registry_base("https://2130706433/")
    assert not forensics.trusted_registry_base("https://registry.home/")
    assert forensics.trusted_registry_base("https://rdap.verisign.com/com/v1/")


def test_vt_domain_ip_file_require_engines_and_freshness(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "fixture-vt")
    monkeypatch.setenv("PHISHMATRIX_VT_SHARE", "1")
    old_ts = int((datetime.now(timezone.utc) - timedelta(days=45)).timestamp())
    fresh_ts = int((datetime.now(timezone.utc) - timedelta(days=2)).timestamp())

    async def check(payload, fn):
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json=payload))) as client:
            return await fn(client)

    empty = {"data": {"attributes": {"last_analysis_stats": {}, "last_analysis_date": fresh_ts}}}
    stale = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 50}, "last_analysis_date": old_ts}}}
    ip_low = {"data": {"attributes": {"last_analysis_stats": {"malicious": 1, "harmless": 50}, "last_analysis_date": fresh_ts}}}

    assert asyncio.run(check(empty, lambda c: virustotal(c, "8.8.8.8", True)))["status"] == "No record"
    assert asyncio.run(check(stale, lambda c: virustotal(c, "8.8.8.8", True)))["status"] == "Stale no match"
    assert asyncio.run(check(ip_low, lambda c: virustotal(c, "8.8.8.8", True)))["status"] == "Weak signal"
    assert asyncio.run(check(stale, lambda c: virustotal_file(c, "d" * 64)))["status"] == "Stale no match"
    assert asyncio.run(check(empty, lambda c: virustotal_file(c, "d" * 64)))["status"] == "No record"


def test_enrich_email_links_does_not_double_count_lexical_only(monkeypatch):
    async def fake_whois(client, domain):
        return forensics.unknown_registration(domain)

    async def fake_vt_url(client, url):
        return {"status": "No match", "scope": "url", "malicious": 0, "total_engines": 70, "fresh": True}

    monkeypatch.setattr("app.orchestrator.lookup_whois_rdap", fake_whois)
    monkeypatch.setattr("app.orchestrator.virustotal_url", fake_vt_url)
    # Local lexical lure only, live VT clean & WHOIS unavailable -> must NOT emit EMAIL_LIVE_SUSPICIOUS_LINK
    rows, extra = asyncio.run(enrich_email_links(["https://sbi-kyc-update.xyz/verify"]))
    assert len(rows) == 1
    assert extra == []
