import asyncio
from datetime import datetime, timezone

import httpx
import pytest

from app.engines import forensics
from app.orchestrator import investigate_target


class FixedClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return cls(2026, 12, 22, 12, 0, tzinfo=timezone.utc).astimezone(tz)


def run(handler, coro_fn):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await coro_fn(client)

    return asyncio.run(go())


def test_expanded_whois_servers_include_common_and_abused_tlds():
    for tld in ("com", "net", "in", "org", "info", "io", "co", "ai", "xyz", "app", "dev", "top", "buzz", "icu", "online", "site", "shop", "uk", "de", "me"):
        assert tld in forensics.WHOIS_SERVERS


def test_whoisxml_fallback_when_rdap_fails(monkeypatch):
    monkeypatch.setattr(forensics, "datetime", FixedClock)
    monkeypatch.setattr(forensics, "raw_socket_whois", lambda d: {})
    monkeypatch.setenv("WHOISXML_API_KEY", "fixture-whoisxml")
    monkeypatch.delenv("IP2WHOIS_API_KEY", raising=False)
    monkeypatch.delenv("APILAYER_WHOIS_API_KEY", raising=False)

    def handler(request):
        if request.url.host == "rdap.verisign.com":
            return httpx.Response(404)
        if request.url.host == "www.whoisxmlapi.com":
            assert request.url.params["apiKey"] == "fixture-whoisxml"
            assert request.url.params["domainName"] == "fresh-brand.com"
            return httpx.Response(200, json={
                "WhoisRecord": {
                    "registrarName": "NameCheap, Inc.",
                    "registrarIANAID": "1068",
                    "createdDateNormalized": "2026-12-22 06:00:00 UTC",
                    "updatedDateNormalized": "2026-12-22 07:00:00 UTC",
                    "expiresDateNormalized": "2027-12-22 06:00:00 UTC",
                    "status": "clientHold clientTransferProhibited",
                    "nameServers": {"hostNames": ["ns1.fresh-brand.com", "ns2.fresh-brand.com"]},
                    "registrant": {"organization": "Privacy Protect", "country": "US"},
                    "contactEmail": "abuse@namecheap.example",
                }
            })
        return httpx.Response(404)

    res = run(handler, lambda c: forensics.lookup_whois_rdap(c, "login.fresh-brand.com"))
    assert res["registration_status"] == "confirmed"
    assert res["registration_source"] == "WhoisXML"
    assert res["registrar"] == "NameCheap, Inc."
    assert res["registrar_iana_id"] == "1068"
    assert res["is_registered_within_24h"] is True
    assert res["registration_lifespan_days"] == 365
    assert "clientHold" in res["status"]
    assert res["registrant_country"] == "US"
    assert res["abuse_contact"] == "abuse@namecheap.example"
    assert any(step["source"] == "WhoisXML" for step in res["lookup_chain"])


def test_ip2whois_fallback(monkeypatch):
    monkeypatch.setattr(forensics, "datetime", FixedClock)
    monkeypatch.setattr(forensics, "raw_socket_whois", lambda d: {})
    monkeypatch.delenv("WHOISXML_API_KEY", raising=False)
    monkeypatch.setenv("IP2WHOIS_API_KEY", "fixture-ip2whois")
    monkeypatch.delenv("APILAYER_WHOIS_API_KEY", raising=False)

    def handler(request):
        if request.url.host == "api.ip2whois.com":
            assert request.url.params["key"] == "fixture-ip2whois"
            return httpx.Response(200, json={
                "domain": "sample-check.com",
                "create_date": "2026-12-10T00:00:00Z",
                "update_date": "2026-12-11T00:00:00Z",
                "expire_date": "2027-12-10T00:00:00Z",
                "domain_age": 12,
                "status": "ok",
                "registrar": {"name": "Porkbun LLC", "iana_id": "1861"},
                "nameservers": ["ns1.example.com"],
                "registrant": {"country": "IN", "organization": "Example Org"},
            })
        return httpx.Response(404)

    res = run(handler, lambda c: forensics.lookup_whois_rdap(c, "sample-check.com"))
    assert res["registration_source"] == "IP2WHOIS"
    assert res["registrar"] == "Porkbun LLC"
    assert res["domain_age_days"] == 12
    assert res["registrant_country"] == "IN"


def test_apilayer_whois_fallback(monkeypatch):
    monkeypatch.setattr(forensics, "datetime", FixedClock)
    monkeypatch.setattr(forensics, "raw_socket_whois", lambda d: {})
    monkeypatch.delenv("WHOISXML_API_KEY", raising=False)
    monkeypatch.delenv("IP2WHOIS_API_KEY", raising=False)
    monkeypatch.setenv("APILAYER_WHOIS_API_KEY", "fixture-apilayer")

    def handler(request):
        if request.url.host == "api.apilayer.com":
            assert request.headers["apikey"] == "fixture-apilayer"
            return httpx.Response(200, json={
                "result": {
                    "domain_name": "api-test.com",
                    "creation_date": "2026-12-20T05:00:00Z",
                    "expiration_date": "2027-12-20T05:00:00Z",
                    "registrar": "Cloudflare, Inc.",
                    "status": ["serverHold"],
                    "name_servers": ["ns1.cloudflare.com"],
                    "dnssec": "unsigned",
                }
            })
        return httpx.Response(404)

    res = run(handler, lambda c: forensics.lookup_whois_rdap(c, "api-test.com"))
    assert res["registration_source"] == "APILayer WHOIS"
    assert res["dnssec"] == "unsigned"
    assert "serverHold" in res["status"]


def test_rdap_org_follows_single_safe_redirect_and_rejects_unsafe(monkeypatch):
    monkeypatch.setattr(forensics, "datetime", FixedClock)
    monkeypatch.setattr(forensics, "raw_socket_whois", lambda d: {})
    for k in ("WHOISXML_API_KEY", "IP2WHOIS_API_KEY", "APILAYER_WHOIS_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(forensics, "bootstrap_cache", {"retry_at": 9e12, "services": {}})

    def safe_handler(request):
        if request.url.host == "rdap.org":
            return httpx.Response(302, headers={"Location": "https://rdap.safe-registry.org/domain/safe-tld.xyz"})
        if request.url.host == "rdap.safe-registry.org":
            return httpx.Response(200, json={
                "ldhName": "safe-tld.xyz",
                "events": [
                    {"eventAction": "registration", "eventDate": "2026-12-21T10:00:00Z"},
                    {"eventAction": "expiration", "eventDate": "2027-12-21T10:00:00Z"},
                ],
                "status": ["client transfer prohibited"],
                "secureDNS": {"delegationSigned": True},
            })
        return httpx.Response(404)

    safe_res = run(safe_handler, lambda c: forensics.lookup_whois_rdap(c, "safe-tld.xyz"))
    assert safe_res["registration_status"] == "confirmed"
    assert safe_res["dnssec"] == "signed"
    assert "clientTransferProhibited" in safe_res["status"]

    for bad_location in ("http://127.0.0.1/domain/x.xyz", "https://evil.local/domain/x.xyz", "https://192.0.2.10/domain/x.xyz"):
        visited = []

        def bad_handler(request, loc=bad_location):
            visited.append(request.url.host)
            if request.url.host == "rdap.org":
                return httpx.Response(302, headers={"Location": loc})
            pytest.fail(f"Must not follow unsafe redirect to {request.url}")

        res = run(bad_handler, lambda c: forensics.lookup_whois_rdap(c, "x.xyz"))
        assert res["registration_status"] == "unavailable"
        assert "127.0.0.1" not in visited


def test_orchestrator_scores_whois_hold_and_short_lifespan_under_cap(monkeypatch):
    async def fake_whois(client, domain):
        return {
            "queried_domain": domain,
            "registrar": "Example Registrar",
            "creation_date": "2026-12-22",
            "updated_date": "2026-12-22",
            "expiry_date": "2027-12-22",
            "registration_timestamp": "2026-12-22T08:00:00+00:00",
            "registration_source": "RDAP",
            "registration_status": "confirmed",
            "domain_age_days": 0,
            "is_registered_within_24h": True,
            "is_newly_registered": True,
            "registration_lifespan_days": 365,
            "abuse_contact": None,
            "nameservers": ["ns1.example.net"],
            "registrar_iana_id": None,
            "status": ["clientHold"],
            "dnssec": "unsigned",
            "registrant_org": None,
            "registrant_country": None,
            "lookup_chain": [],
        }

    async def fake_feeds(client, url, domain, ip):
        return {}

    monkeypatch.setattr("app.orchestrator.lookup_whois_rdap", fake_whois)
    monkeypatch.setattr("app.orchestrator.query_all_threat_feeds", fake_feeds)
    res = asyncio.run(investigate_target("https://burn-domain.example/"))
    ids = {item["rule_id"] for item in res["evidence"]}
    assert {"NRD_24H", "WHOIS_HOLD_STATUS", "WHOIS_SHORT_LIFESPAN"} <= ids
    assert res["contributions"]["registration"] == 50
    assert res["verdict"] == "SUSPICIOUS"
