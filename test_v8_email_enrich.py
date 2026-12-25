from fastapi.testclient import TestClient

from app import orchestrator
from app.main import app


def test_email_scan_enrich_links_off_by_default(monkeypatch):
    async def boom(*args, **kwargs):
        raise AssertionError("Should not enrich links when enrich_links is False")

    monkeypatch.setattr(orchestrator, "enrich_email_links", boom)
    client = TestClient(app)
    res = client.post("/api/v1/email-scan", json={"raw_email": "From: a@example.org\n\nCheck https://evil.example/login"})
    assert res.status_code == 200
    assert "link_enrichment" not in res.json()


def test_email_scan_enrich_links_malicious_hits_high_confidence(monkeypatch):
    seen_urls = []

    async def fake_whois(client, domain):
        from app.engines.forensics import unknown_registration
        return unknown_registration(domain)

    async def fake_vt_url(client, url):
        seen_urls.append(url)
        if "evil.example" in url:
            return {"status": "Match", "scope": "url", "malicious": 4, "total_engines": 75}
        return {"status": "No match", "scope": "url", "malicious": 0, "total_engines": 75}

    monkeypatch.setattr("app.orchestrator.lookup_whois_rdap", fake_whois)
    monkeypatch.setattr("app.orchestrator.virustotal_url", fake_vt_url)
    client = TestClient(app)
    raw = (
        "From: info@example.org\n\n"
        "Visit https://github.com/ or https://evil.example/login or "
        "https://two.example/a or https://three.example/b or https://four.example/c"
    )
    res = client.post("/api/v1/email-scan", json={"raw_email": raw, "enrich_links": True})
    assert res.status_code == 200
    data = res.json()
    assert len(data["link_enrichment"]) == 3
    assert all("github.com" not in item["url"] for item in data["link_enrichment"])
    assert data["verdict"] == "HIGH_CONFIDENCE_PHISHING"
    assert data["risk_score"] >= 80
    ev = {row["rule_id"]: row for row in data["evidence"]}
    assert ev["EMAIL_LIVE_MALICIOUS_LINK"]["score_contribution"] == 80


def test_email_scan_enrich_links_suspicious_and_rate_limit(monkeypatch):
    async def fake_whois(client, domain):
        from app.engines.forensics import unknown_registration
        return unknown_registration(domain)

    async def fake_vt_url(client, url):
        if "warn.example" in url:
            return {"status": "Weak signal · scored", "scope": "url", "malicious": 1, "total_engines": 70}
        return {"status": "Rate limited", "scope": "url"}

    monkeypatch.setattr("app.orchestrator.lookup_whois_rdap", fake_whois)
    monkeypatch.setattr("app.orchestrator.virustotal_url", fake_vt_url)
    client = TestClient(app)
    raw = "From: info@example.org\n\nCheck https://warn.example/p and https://limited.example/q"
    res = client.post("/api/v1/email-scan", json={"raw_email": raw, "enrich_links": True})
    assert res.status_code == 200
    data = res.json()
    assert data["verdict"] == "SUSPICIOUS"
    ev = {row["rule_id"]: row for row in data["evidence"]}
    assert ev["EMAIL_LIVE_SUSPICIOUS_LINK"]["score_contribution"] == 35
    assert any(item["virustotal_url"]["status"] == "Rate limited" for item in data["link_enrichment"])
