import asyncio
import base64
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from app.engines.threat_intel import (
    query_all_threat_feeds,
    virustotal_file,
    virustotal_lookup,
    virustotal_url,
    vt_url_id,
)
from app.main import app
from app.orchestrator import investigate_target, reputation_coverage
from app.scoring import VERSION


def run(handler, coro_fn):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await coro_fn(client)

    return asyncio.run(go())


def decode_vt_id(url_id: str) -> str:
    padding = "=" * (-len(url_id) % 4)
    return base64.urlsafe_b64decode((url_id + padding).encode("ascii")).decode("utf-8")


def vt_url_payload(malicious=0, suspicious=0, harmless=60, undetected=20, days_ago=1):
    ts = int((datetime.now(timezone.utc) - timedelta(days=days_ago)).timestamp())
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                },
                "reputation": -10 if malicious else 5,
                "categories": {"Forcepoint": "phishing", "BitDefender": "malware"},
                "last_analysis_date": ts,
            }
        }
    }


def test_version_is_8_1_0():
    assert VERSION == "8.1.0"


def test_vt_url_id_matches_rfc4648_unpadded_base64url():
    url = "https://example.com/login"
    uid = vt_url_id(url)
    assert "=" not in uid
    assert decode_vt_id(uid) == url


def test_vt_url_strips_query_by_default_and_includes_on_opt_in(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "fixture-vt")
    monkeypatch.setenv("PHISHMATRIX_VT_SHARE", "1")
    monkeypatch.delenv("PHISHMATRIX_VT_URL_QUERY_SHARE", raising=False)
    seen_ids = []

    def handler(request):
        uid = request.url.path.rsplit("/", 1)[-1]
        seen_ids.append(decode_vt_id(uid))
        return httpx.Response(200, json=vt_url_payload(malicious=0, suspicious=0))

    raw = "https://example.com/auth/login?token=supersecret&email=victim@corp.example"
    res = run(handler, lambda c: virustotal_url(c, raw))
    assert seen_ids == ["https://example.com/auth/login"]
    assert res["query_excluded"] is True
    assert res["status"] == "No match"
    assert res["permalink"].startswith("https://www.virustotal.com/gui/url/")

    seen_ids.clear()
    monkeypatch.setenv("PHISHMATRIX_VT_URL_QUERY_SHARE", "1")
    res_full = run(handler, lambda c: virustotal_url(c, raw))
    assert seen_ids == [raw]
    assert res_full["query_excluded"] is False


def test_vt_url_scoring_tiers_and_freshness(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "fixture-vt")
    monkeypatch.setenv("PHISHMATRIX_VT_SHARE", "1")
    url = "https://login.example/verify"

    mal = run(lambda r: httpx.Response(200, json=vt_url_payload(malicious=2)), lambda c: virustotal_url(c, url))
    assert mal["status"] == "Match"
    assert mal["malicious"] == 2
    assert mal["total_engines"] == 82

    weak_m1 = run(lambda r: httpx.Response(200, json=vt_url_payload(malicious=1)), lambda c: virustotal_url(c, url))
    assert weak_m1["status"] == "Weak signal · scored"

    weak_s2 = run(lambda r: httpx.Response(200, json=vt_url_payload(malicious=0, suspicious=2)), lambda c: virustotal_url(c, url))
    assert weak_s2["status"] == "Weak signal · scored"

    weak_s1 = run(lambda r: httpx.Response(200, json=vt_url_payload(malicious=0, suspicious=1)), lambda c: virustotal_url(c, url))
    assert weak_s1["status"] == "Weak signal"

    stale = run(lambda r: httpx.Response(200, json=vt_url_payload(malicious=0, suspicious=0, days_ago=45)), lambda c: virustotal_url(c, url))
    assert stale["status"] == "Stale no match"

    fresh = run(lambda r: httpx.Response(200, json=vt_url_payload(malicious=0, suspicious=0, days_ago=5)), lambda c: virustotal_url(c, url))
    assert fresh["status"] == "No match"
    assert fresh["fresh"] is True


def test_vt_url_submit_opt_in_and_query_guard(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "fixture-vt")
    monkeypatch.setenv("PHISHMATRIX_VT_SHARE", "1")
    monkeypatch.setenv("PHISHMATRIX_VT_SUBMIT", "1")
    monkeypatch.delenv("PHISHMATRIX_VT_URL_QUERY_SHARE", raising=False)
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.method == "GET" and request.url.path.startswith("/api/v3/urls/"):
            return httpx.Response(404)
        if request.method == "POST" and request.url.path == "/api/v3/urls":
            assert b"secret=1" not in request.content
            return httpx.Response(200, json={"data": {"id": "analysis-123"}})
        if request.method == "GET" and request.url.path == "/api/v3/analyses/analysis-123":
            return httpx.Response(200, json={"data": {"attributes": {"status": "completed", "stats": {"malicious": 3, "suspicious": 0, "harmless": 40, "undetected": 10}}}})
        return httpx.Response(404)

    res = run(handler, lambda c: virustotal_url(c, "https://fresh-phish.example/login?secret=1"))
    assert calls[0][0] == "GET"
    assert ("POST", "/api/v3/urls") in calls
    assert res["status"] == "Match"
    assert res["submitted"] is True

    calls.clear()

    def queued(request):
        if request.method == "GET" and request.url.path.startswith("/api/v3/urls/"):
            return httpx.Response(404)
        if request.method == "POST":
            return httpx.Response(200, json={"data": {"id": "analysis-q"}})
        return httpx.Response(200, json={"data": {"attributes": {"status": "queued"}}})

    pending = run(queued, lambda c: virustotal_url(c, "https://new-phish.example/login"))
    assert pending["status"] == "Submitted · pending"


def test_vt_url_disabled_when_share_off(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "fixture-vt")
    monkeypatch.setenv("PHISHMATRIX_VT_SHARE", "0")
    res = run(lambda r: pytest.fail("Should not make HTTP call"), lambda c: virustotal_url(c, "https://example.com/a"))
    assert res["status"] == "Sharing disabled"


def test_vt_file_hash_tiers(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "fixture-vt")
    monkeypatch.setenv("PHISHMATRIX_VT_SHARE", "1")
    digest = "b" * 64

    clean = run(lambda r: httpx.Response(200, json=vt_url_payload(malicious=0)), lambda c: virustotal_file(c, digest))
    assert clean["status"] == "No match"

    listed = run(lambda r: httpx.Response(200, json=vt_url_payload(malicious=3)), lambda c: virustotal_file(c, digest))
    assert listed["status"] == "Match"

    confirmed = run(lambda r: httpx.Response(200, json=vt_url_payload(malicious=7)), lambda c: virustotal_file(c, digest))
    assert confirmed["status"] == "Confirmed"
    assert confirmed["permalink"] == f"https://www.virustotal.com/gui/file/{digest}"


def test_reputation_coverage_honors_fresh_vt_url_only_when_no_query_or_fragment():
    base_target = {"domain": "example.com", "resolved_ip": None, "path": "/page", "query": "", "has_fragment": False, "url": "https://example.com/page"}
    fresh_feed = {"virustotal_url": {"scope": "url", "status": "No match", "fresh": True, "query_excluded": False}}
    cov = reputation_coverage(base_target, fresh_feed, False)
    assert cov["sufficient_for_no_match"] is True
    assert "VirusTotal · URL" in cov["negative_sources"]

    stale_feed = {"virustotal_url": {"scope": "url", "status": "Stale no match", "fresh": False, "query_excluded": False}}
    assert reputation_coverage(base_target, stale_feed, False)["sufficient_for_no_match"] is False

    query_target = {**base_target, "query": "a=1", "url": "https://example.com/page?a=1"}
    stripped_feed = {"virustotal_url": {"scope": "url", "status": "No match", "fresh": True, "query_excluded": True}}
    assert reputation_coverage(query_target, stripped_feed, False)["sufficient_for_no_match"] is False

    frag_target = {**base_target, "has_fragment": True}
    assert reputation_coverage(frag_target, fresh_feed, False)["sufficient_for_no_match"] is False


def test_vt_lookup_auto_dispatches_url_domain_ip_hash(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "fixture-vt")
    monkeypatch.setenv("PHISHMATRIX_VT_SHARE", "1")
    paths = []

    def handler(request):
        paths.append(request.url.path)
        return httpx.Response(200, json=vt_url_payload(malicious=0))

    assert run(handler, lambda c: virustotal_lookup(c, "https://example.com/login"))["scope"] == "url"
    assert run(handler, lambda c: virustotal_lookup(c, "example.com"))["scope"] == "domain"
    assert run(handler, lambda c: virustotal_lookup(c, "8.8.8.8"))["scope"] == "ip"
    assert run(handler, lambda c: virustotal_lookup(c, "a" * 64))["scope"] == "hash"
    assert paths[0].startswith("/api/v3/urls/")
    assert paths[1] == "/api/v3/domains/example.com"
    assert paths[2] == "/api/v3/ip_addresses/8.8.8.8"
    assert paths[3] == f"/api/v3/files/{'a' * 64}"


def test_orchestrator_scores_vt_url_weak_and_exact_malicious(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "fixture-vt")
    monkeypatch.setenv("PHISHMATRIX_VT_SHARE", "1")

    async def fake_rdap(client, domain):
        from app.engines.forensics import unknown_registration
        return unknown_registration(domain)

    async def fake_feeds_weak(client, url, domain, ip):
        return {
            "virustotal": {"status": "No match", "scope": "domain"},
            "virustotal_url": {"status": "Weak signal · scored", "scope": "url", "malicious": 1, "total_engines": 80},
        }

    monkeypatch.setattr("app.orchestrator.lookup_whois_rdap", fake_rdap)
    monkeypatch.setattr("app.orchestrator.query_all_threat_feeds", fake_feeds_weak)
    res_weak = asyncio.run(investigate_target("https://maybe-phish.example/login"))
    assert res_weak["verdict"] == "SUSPICIOUS"
    assert any(item["rule_id"] == "TI_VT_URL_WEAK" for item in res_weak["evidence"])

    async def fake_feeds_mal(client, url, domain, ip):
        return {
            "virustotal": {"status": "Match", "scope": "domain", "malicious": 4},
            "virustotal_url": {"status": "Match", "scope": "url", "malicious": 5, "total_engines": 80},
        }

    monkeypatch.setattr("app.orchestrator.query_all_threat_feeds", fake_feeds_mal)
    res_mal = asyncio.run(investigate_target("https://evil-phish.example/login"))
    assert res_mal["verdict"] == "MALICIOUS"
    assert res_mal["risk_score"] >= 70
