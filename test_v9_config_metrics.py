import pytest

from app.scoring import RULES, VERSION, assess, finding


def test_config_validation_and_metrics(monkeypatch):
    from app.config import Metrics, load_settings

    monkeypatch.setenv("PHISHMATRIX_OFFLINE", "1")
    monkeypatch.setenv("PHISHMATRIX_IOC_DB", "custom-ioc.db")
    monkeypatch.setenv("PHISHMATRIX_FEED_TIMEOUT", "12")
    monkeypatch.setenv("PHISHMATRIX_RATE_LIMIT", "45")
    settings = load_settings()
    assert settings.offline is True
    assert settings.ioc_db_path.name == "custom-ioc.db"
    assert settings.feed_timeout_s == 12.0
    assert settings.rate_limit_per_min == 45
    assert settings.schema_version == "2.0"

    monkeypatch.setenv("PHISHMATRIX_RATE_LIMIT", "not-a-number")
    with pytest.raises(ValueError):
        load_settings()

    m = Metrics()
    m.record_scan("url", "SUSPICIOUS", 120.5)
    m.record_cache(hit=True)
    m.record_cache(hit=False)
    m.record_provider_error("doh")
    snap = m.snapshot()
    assert snap["scans_total"] == 1
    assert snap["scans_by_mode"]["url"] == 1
    assert snap["scans_by_verdict"]["SUSPICIOUS"] == 1
    assert snap["cache_hits"] == 1 and snap["cache_misses"] == 1
    assert snap["provider_errors"]["doh"] == 1
    prom = m.to_prometheus()
    assert "phishmatrix_scans_total 1" in prom


def test_scoring_v2_fields_confidence_and_enterprise_rules():
    assert VERSION == "8.1.0"
    for rule_id in (
        "TI_FEED_CIDR", "TI_KEV_CONTEXT", "TI_DOH_NO_MX", "TI_DOH_NO_SPF_DMARC",
        "TI_CT_HIGH_CHURN", "TI_CT_WILDCARD_NEW", "TI_ASN_HIGH_RISK", "URL_AT_AUTHORITY",
        "HTML_HIDDEN_DOM", "HTML_DATA_URI_LURE", "HTML_OBFUSCATED_JS",
        "EMAIL_RECEIVED_DELAY_ANOMALY", "EMAIL_RECEIVED_FORGED_HOP",
        "EMAIL_MSGID_MISMATCH", "EMAIL_MAGIC_BYTES_MISMATCH", "FILE_MAGIC_MISMATCH",
    ):
        assert rule_id in RULES

    res = assess(
        [
            finding("TI_URL_EXACT", "OpenPhish", "Exact match"),
            finding("NRD_24H", "RDAP", "Registered today"),
        ],
        coverage_sufficient=False,
    )
    assert res["schema_version"] == "2.0"
    assert res["confidence"] == "HIGH"
    assert res["provenance"] == ["OpenPhish", "RDAP"]
    assert res["evidence"][0]["analyst_note"]
    assert res["evidence"][0]["evidence_provenance"] == "OpenPhish"
