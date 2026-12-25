import base64
from datetime import datetime, timedelta, timezone
from itertools import count

from fastapi.testclient import TestClient

from app.main import app

CLIENTS = count(900)


def make_client():
    return TestClient(app, client=(f"ent-v9-{next(CLIENTS)}", 50000))


def test_health_metrics_ioc_status_kev_and_artifact_scan(tmp_path, monkeypatch):
    from app.ioc_store import IOCStore

    db = tmp_path / "api-ioc.db"
    monkeypatch.setenv("PHISHMATRIX_IOC_DB", str(db))
    store = IOCStore(db)
    future = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()
    pe = b"MZ\x90\x00\x03\x00\x00\x00sample"
    import hashlib
    sha = hashlib.sha256(pe).hexdigest()
    store.replace_feed(
        "URLhaus",
        [{"kind": "hash", "value": sha, "threat_type": "malware", "confidence": "high", "expires_at": future}],
        ttl_hours=24,
        status="ok",
    )
    store.replace_kev(
        [{"cveID": "CVE-2026-2222", "vendorProject": "TestCo", "product": "Edge", "vulnerabilityName": "Bypass", "dateAdded": "2026-12-01"}],
        ttl_hours=24,
        status="ok",
    )

    with make_client() as client:
        health = client.get("/health").json()
        assert health["status"] == "online"
        assert health["schema_version"] == "2.0"
        assert health["ioc_db"]["total_iocs"] == 1

        ioc_status = client.get("/api/v1/ioc/status").json()
        assert ioc_status["total_iocs"] == 1

        kev = client.get("/api/v1/kev?q=Edge").json()
        assert len(kev["results"]) == 1 and kev["results"][0]["cve_id"] == "CVE-2026-2222"

        art = client.post("/api/v1/artifact-scan", json={
            "filename": "receipt.pdf",
            "declared_mime": "application/pdf",
            "content_base64": base64.b64encode(pe).decode("ascii"),
        })
        assert art.status_code == 200
        body = art.json()
        assert body["artifact"]["detected_type"] == "pe_executable"
        assert body["artifact"]["mismatch"] is True
        assert body["ioc_hits"]
        assert body["schema_version"] == "2.0"

        metrics = client.get("/metrics").json()
        assert "scans_total" in metrics
        prom = client.get("/metrics?format=prom")
        assert prom.status_code == 200
        assert "phishmatrix_scans_total" in prom.text


def test_background_ioc_sync_returns_202_without_blocking(tmp_path, monkeypatch):
    import threading
    import sync_feeds

    done = threading.Event()
    monkeypatch.setenv("PHISHMATRIX_IOC_DB", str(tmp_path / "bg-ioc.db"))

    def fake_sync(*, db_path, feeds, timeout_s):
        done.set()
        return {"feeds": {}, "telemetry": {}}

    monkeypatch.setattr(sync_feeds, "sync_all", fake_sync)
    with make_client() as client:
        resp = client.post("/api/v1/ioc/sync", json={"background": True})
        assert resp.status_code == 202
        assert resp.json()["status"] == "syncing"
        assert done.wait(timeout=3.0)
        status = client.get("/api/v1/ioc/status").json()
        assert "sync_in_progress" in status


def test_shodan_403_falls_back_to_internetdb(monkeypatch):
    import asyncio
    import httpx
    from app.engines.legacy_intel import additional_lookups

    monkeypatch.setenv("SHODAN_API_KEY", "fixture-free-tier")
    monkeypatch.setenv("PHISHMATRIX_PUBLIC_INTEL", "1")
    seen_hosts = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host)
        if request.url.host == "api.shodan.io":
            return httpx.Response(403, json={"error": "Requires membership"})
        if request.url.host == "internetdb.shodan.io":
            return httpx.Response(200, json={"ports": [80, 443]})
        return httpx.Response(503)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await additional_lookups(client, "https://example.org/", "example.org", "93.184.216.34", "domain")

    out = asyncio.run(run())
    assert "api.shodan.io" in seen_hosts
    assert "internetdb.shodan.io" in seen_hosts
    assert out["shodan"]["status"] == "Access denied"
    assert out["internetdb"]["status"] == "Observed"


def test_urlhaus_download_cap_uses_larger_limit(monkeypatch):
    import io
    import zipfile
    import sync_feeds

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("recent.csv", "1,2026-12-25,http://bad.example/x,online\n")
    decoded = sync_feeds._decode_possible_zip(buf.getvalue())
    parsed = sync_feeds._parse_urlhaus_csv(decoded, 48)
    assert len(parsed) == 1
    assert parsed[0]["value"] == "http://bad.example/x"
    assert sync_feeds.MAX_URLHAUS_BYTES > sync_feeds.MAX_FEED_BYTES


def test_ml_high_risk_scores_kaggle_defacement_without_flagging_benign_http():
    import asyncio
    from app.orchestrator import investigate_target

    defac = asyncio.run(investigate_target("http://www.garage-pirenne.be/index.php", offline=True))
    assert defac["dataset_model"]["score"] >= 0.90
    assert defac["risk_score"] >= 12
    assert any(item["rule_id"] == "ML_HIGH_RISK_URL" for item in defac["evidence"])

    phish = asyncio.run(investigate_target("br-icloud.com.br", offline=True))
    assert phish["verdict"] == "SUSPICIOUS"
    assert phish["risk_score"] >= 30

    http_benign = asyncio.run(investigate_target("http://example.com/", offline=True))
    assert not any(item["rule_id"] == "ML_HIGH_RISK_URL" for item in http_benign["evidence"])

    archived_benign = asyncio.run(investigate_target("bopsecrets.org/rexroth/cr/1.htm", offline=True))
    assert archived_benign["risk_score"] == 0
