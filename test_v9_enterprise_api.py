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
