import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest


def test_ioc_store_bloom_dedup_ttl_cidr_and_kev(tmp_path):
    from app.ioc_store import IOCStore

    db = tmp_path / "ioc.db"
    store = IOCStore(db)
    now = datetime.now(timezone.utc)
    future = (now + timedelta(hours=24)).isoformat()
    past = (now - timedelta(hours=1)).isoformat()

    count = store.replace_feed(
        "OpenPhish",
        [
            {"kind": "url", "value": "https://evil.example/login", "threat_type": "phishing", "confidence": "high", "expires_at": future},
            {"kind": "url", "value": "https://evil.example/login", "threat_type": "phishing", "confidence": "high", "expires_at": future},
            {"kind": "domain", "value": "drop.example", "threat_type": "phishing", "confidence": "high", "expires_at": future},
            {"kind": "url", "value": "https://expired.example/old", "threat_type": "phishing", "confidence": "high", "expires_at": past},
            {"kind": "hash", "value": "a" * 64, "threat_type": "malware", "confidence": "high", "expires_at": future},
        ],
        ttl_hours=24,
        status="ok",
    )
    assert count == 3  # deduplicated + expired skipped

    store.replace_cidrs(
        "Spamhaus DROP",
        [{"cidr": "198.51.100.0/24", "threat_type": "drop_netblock", "expires_at": future}],
        ttl_hours=24,
        status="ok",
    )
    store.replace_kev(
        [
            {
                "cveID": "CVE-2026-0001",
                "vendorProject": "Acme",
                "product": "MailGate",
                "vulnerabilityName": "Auth Bypass",
                "dateAdded": "2026-10-01",
                "dueDate": "2026-10-22",
                "knownRansomwareCampaignUse": "Known",
            }
        ],
        ttl_hours=24,
        status="ok",
    )

    hit = store.lookup(url="https://evil.example/login", domain="evil.example", ip=None)
    assert hit["status"] == "Match"
    assert any(h["scope"] == "url" and h["source"] == "OpenPhish" for h in hit["hits"])

    exp = store.lookup(url="https://expired.example/old", domain="expired.example", ip=None)
    assert exp["status"] == "No match"

    cidr_hit = store.lookup(url="https://host.example/", domain="host.example", ip="198.51.100.42")
    assert cidr_hit["status"] == "Match"
    assert cidr_hit["cidr_hits"][0]["cidr"] == "198.51.100.0/24"

    hash_hit = store.lookup(url="", domain="", ip=None, file_hash="A" * 64)
    assert hash_hit["status"] == "Match"
    assert hash_hit["hits"][0]["scope"] == "hash"

    kev = store.kev_search("MailGate")
    assert len(kev) == 1 and kev[0]["cve_id"] == "CVE-2026-0001"

    tel = store.telemetry()
    assert tel["total_iocs"] == 3
    assert tel["total_cidrs"] == 1
    assert tel["total_kev"] == 1
    assert tel["last_synced"] is not None
    assert tel["bloom_size"] > 0


def test_ioc_store_atomic_failure_keeps_previous_data(tmp_path):
    from app.ioc_store import IOCStore

    store = IOCStore(tmp_path / "ioc.db")
    future = (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat()
    store.replace_feed(
        "OpenPhish",
        [{"kind": "domain", "value": "keepme.example", "threat_type": "phishing", "confidence": "high", "expires_at": future}],
        ttl_hours=12,
        status="ok",
    )
    # Invalid record inside batch must not wipe existing valid data on error
    with pytest.raises(ValueError):
        store.replace_feed("OpenPhish", [{"kind": "invalid_kind", "value": "x", "expires_at": future}], ttl_hours=12, status="ok")
    assert store.lookup(url="", domain="keepme.example", ip=None)["status"] == "Match"


def test_sync_feeds_parses_local_files_and_handles_missing_abusech_key(tmp_path, monkeypatch):
    import sync_feeds

    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    openphish_file = tmp_path / "openphish.txt"
    openphish_file.write_text("https://phish-sync.example/login\nnot-a-url\n", encoding="utf-8")

    spamhaus_file = tmp_path / "drop.txt"
    spamhaus_file.write_text("; Spamhaus DROP\n203.0.113.0/24 ; SBL999\n", encoding="utf-8")

    kev_file = tmp_path / "kev.json"
    kev_file.write_text(
        json.dumps({
            "vulnerabilities": [
                {"cveID": "CVE-2026-1111", "vendorProject": "Vendor", "product": "VPN", "vulnerabilityName": "RCE", "dateAdded": "2026-11-01"}
            ]
        }),
        encoding="utf-8",
    )

    feodo_file = tmp_path / "feodo.csv"
    feodo_file.write_text('# comment\n"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"\n"2026-12-01","198.51.100.7","443","online","2026-12-20","QakBot"\n', encoding="utf-8")

    sslbl_file = tmp_path / "sslbl.csv"
    sslbl_file.write_text('# comment\n2026-12-01 00:00:00,198.51.100.9,443\n', encoding="utf-8")

    db = tmp_path / "sync.db"
    summary = sync_feeds.sync_all(
        db_path=db,
        feeds=["openphish", "spamhaus_drop", "cisa_kev", "feodo", "sslbl", "urlhaus", "threatfox"],
        local_files={
            "openphish": openphish_file,
            "spamhaus_drop": spamhaus_file,
            "cisa_kev": kev_file,
            "feodo": feodo_file,
            "sslbl": sslbl_file,
        },
    )
    assert summary["feeds"]["openphish"]["status"] == "ok"
    assert summary["feeds"]["spamhaus_drop"]["status"] == "ok"
    assert summary["feeds"]["cisa_kev"]["status"] == "ok"
    assert summary["feeds"]["feodo"]["status"] == "ok"
    assert summary["feeds"]["sslbl"]["status"] == "ok"
    assert "auth" in summary["feeds"]["urlhaus"]["detail"].lower()
    assert "auth" in summary["feeds"]["threatfox"]["detail"].lower()

    from app.ioc_store import IOCStore
    store = IOCStore(db)
    assert store.lookup(url="https://phish-sync.example/login", domain="phish-sync.example", ip=None)["status"] == "Match"
    assert store.lookup(url="", domain="", ip="203.0.113.5")["status"] == "Match"
    assert store.lookup(url="", domain="", ip="198.51.100.7")["status"] == "Match"
    assert store.lookup(url="", domain="", ip="198.51.100.9")["status"] == "Match"
    assert store.kev_search("VPN")[0]["cve_id"] == "CVE-2026-1111"
