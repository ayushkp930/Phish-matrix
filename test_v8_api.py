from itertools import count

import httpx
from fastapi.testclient import TestClient

from app.main import app

CLIENTS = count(100)


def make_client():
    return TestClient(app, client=(f"api-v8-{next(CLIENTS)}", 50000))


def test_capabilities_never_leaks_secrets(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "SUPER_SECRET_VT_KEY")
    monkeypatch.setenv("WHOISXML_API_KEY", "SUPER_SECRET_WHOIS_KEY")
    monkeypatch.setenv("PHISHMATRIX_VT_SHARE", "1")
    monkeypatch.setenv("PHISHMATRIX_VT_URL_QUERY_SHARE", "0")
    monkeypatch.setenv("PHISHMATRIX_VT_SUBMIT", "0")
    with make_client() as client:
        res = client.get("/api/v1/capabilities")
    assert res.status_code == 200
    assert "SUPER_SECRET" not in res.text
    body = res.json()
    assert body["version"] == "8.1.0"
    assert body["virustotal"] is True
    assert body["vt_share"] is True
    assert body["vt_url_query_share"] is False
    assert body["whois_api"] == "whoisxml"


def test_whois_endpoint_for_domain_url_ip_and_invalid(monkeypatch):
    async def fake_whois(client, domain):
        return {
            "queried_domain": domain,
            "registrar": "Test Registrar",
            "creation_date": "2020-01-01",
            "updated_date": "2025-01-01",
            "expiry_date": "2028-01-01",
            "registration_timestamp": "2020-01-01T00:00:00+00:00",
            "registration_source": "RDAP",
            "registration_status": "confirmed",
            "domain_age_days": 2500,
            "is_registered_within_24h": False,
            "is_newly_registered": False,
            "registration_lifespan_days": 2922,
            "abuse_contact": None,
            "nameservers": ["ns1.example.com"],
            "registrar_iana_id": "999",
            "status": ["ok"],
            "dnssec": "signed",
            "registrant_org": None,
            "registrant_country": None,
            "lookup_chain": [{"source": "RDAP", "status": "confirmed"}],
        }

    monkeypatch.setattr("app.main.lookup_whois_rdap", fake_whois)
    with make_client() as client:
        dom = client.post("/api/v1/whois", json={"target": "https://sub.example.com/login"})
        assert dom.status_code == 200
        assert dom.json()["whois"]["registrar"] == "Test Registrar"

        ip_res = client.post("/api/v1/whois", json={"target": "8.8.8.8"})
        assert ip_res.status_code == 200
        assert ip_res.json()["whois"]["registration_status"] == "not_applicable"

        bad = client.post("/api/v1/whois", json={"target": "http://127.0.0.1/"})
        assert bad.status_code == 418


def test_virustotal_endpoint_and_hash_lookup_combined(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "fixture-vt")
    monkeypatch.setenv("PHISHMATRIX_VT_SHARE", "1")

    async def fake_vt_lookup(client, indicator, kind="auto"):
        return {"status": "Match", "scope": "url" if indicator.startswith("http") else "domain", "malicious": 4, "total_engines": 70}

    async def fake_malshare(client, digest):
        return {"status": "No record", "scope": "hash"}

    async def fake_vt_file(client, digest):
        return {"status": "Confirmed", "scope": "hash", "malicious": 9, "total_engines": 72}

    monkeypatch.setattr("app.main.virustotal_lookup", fake_vt_lookup)
    monkeypatch.setattr("app.main.malshare_lookup", fake_malshare)
    monkeypatch.setattr("app.main.virustotal_file", fake_vt_file)
    with make_client() as client:
        vt = client.post("/api/v1/virustotal", json={"indicator": "https://evil.example/login", "type": "url"})
        assert vt.status_code == 200
        assert vt.json()["result"]["status"] == "Match"

        h = client.post("/api/v1/hash-lookup", json={"hash": "c" * 64})
        assert h.status_code == 200
        assert h.json()["verdict"] == "MALICIOUS"
        assert h.json()["risk_score"] == 70
        assert "VirusTotal" in h.json()["providers"]


def test_cors_allowlist_and_optional_bearer_token(monkeypatch):
    monkeypatch.setenv("PHISHMATRIX_CORS_ORIGINS", "https://ayushkp930.github.io")
    monkeypatch.setenv("PHISHMATRIX_API_TOKEN", "s3cr3t-token")

    with make_client() as client:
        # Preflight succeeds without token for allowed origin
        pre = client.options(
            "/api/v1/html-scan",
            headers={
                "Origin": "https://ayushkp930.github.io",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type, Authorization",
            },
        )
        assert pre.status_code in (200, 204)
        assert pre.headers["Access-Control-Allow-Origin"] == "https://ayushkp930.github.io"

        # Disallowed origin is blocked
        denied_origin = client.post(
            "/api/v1/html-scan",
            json={"html": "<p>x</p>"},
            headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
        )
        assert denied_origin.status_code == 403

        # Allowed origin without token -> 401
        no_tok = client.post(
            "/api/v1/html-scan",
            json={"html": "<p>x</p>"},
            headers={"Origin": "https://ayushkp930.github.io", "Sec-Fetch-Site": "cross-site"},
        )
        assert no_tok.status_code == 401

        # Allowed origin with wrong token -> 401
        bad_tok = client.post(
            "/api/v1/html-scan",
            json={"html": "<p>x</p>"},
            headers={"Origin": "https://ayushkp930.github.io", "Sec-Fetch-Site": "cross-site", "Authorization": "Bearer nope"},
        )
        assert bad_tok.status_code == 401

        # Allowed origin with correct token -> 200 + CORS header
        ok_cross = client.post(
            "/api/v1/html-scan",
            json={"html": "<p>x</p>"},
            headers={"Origin": "https://ayushkp930.github.io", "Sec-Fetch-Site": "cross-site", "Authorization": "Bearer s3cr3t-token"},
        )
        assert ok_cross.status_code == 200
        assert ok_cross.headers["Access-Control-Allow-Origin"] == "https://ayushkp930.github.io"

        # Same-origin local UI works without token
        ok_local = client.post("/api/v1/html-scan", json={"html": "<p>x</p>"})
        assert ok_local.status_code == 200
        assert "connect-src 'self'" in ok_local.headers["Content-Security-Policy"]
