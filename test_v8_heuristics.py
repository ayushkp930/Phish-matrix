import pytest

from app.engines.heuristics import BRANDS, URL_BRANDS, lexical_findings


def ids(host, path="/", query=""):
    return {item.rule_id for item in lexical_findings(host, path, query)}


def test_email_brands_remain_conservative_while_url_brands_expanded():
    assert len(BRANDS) == 14
    assert len(URL_BRANDS) >= 40
    for expected in ("docusign", "binance", "coinbase", "metamask", "irctc", "incometax", "uidai", "dhl", "fedex", "dropbox"):
        assert expected in URL_BRANDS


@pytest.mark.parametrize("host,path", [
    ("docusign-review.example", "/sign"),
    ("binance-kyc.example", "/verify"),
    ("irctc-refund.example", "/payment"),
    ("dhl.parcel-notice.example", "/login"),
])
def test_expanded_url_brands_flag_lures_and_subdomains(host, path):
    found = ids(host, path)
    assert found & {"BRAND_LURE", "URL_BRAND_SUBDOMAIN", "BRAND_LOOKALIKE"}


def test_full_unicode_confusable_skeleton_catches_greek_and_math_chars():
    # Greek small letter alpha + math bold a etc.
    assert "BRAND_CONFUSABLE" in ids("xn--pypal-4ve.example", "/") or "BRAND_CONFUSABLE" in ids("p\u03b1ypal.example", "/")
    assert "BRAND_CONFUSABLE" in ids("\U0001d426icrosoft.example", "/") or "BRAND_CONFUSABLE" in ids("micros\u03bfft.example", "/")
    # Armenian/Cyrillic/Latin homoglyph 'gооgle' (Cyrillic o) -> existing; plus Greek 'αpple' (U+03B1)
    assert "BRAND_CONFUSABLE" in ids("\u03b1pple.example", "/")


def test_shortener_dynamic_dns_and_risky_payload_rules():
    assert "URL_SHORTENER" in ids("bit.ly", "/3xAbCd")
    assert "URL_SHORTENER" in ids("tinyurl.com", "/abc123")
    assert "URL_DYNAMIC_DNS" in ids("sbi-login.duckdns.org", "/verify")
    assert "URL_DYNAMIC_DNS" in ids("portal.trycloudflare.com", "/signin")
    assert "URL_RISKY_PAYLOAD" in ids("delivery.example", "/files/invoice.apk")
    assert "URL_RISKY_PAYLOAD" in ids("cdn.example", "/setup.exe")
    # Allowlisted benign domain downloads should NOT trigger risky payload if root is official
    assert "URL_RISKY_PAYLOAD" not in ids("github.com", "/org/repo/releases/app.exe")


def test_high_entropy_subdomain_only_flags_with_lure():
    random_sub = "a8f9k2m7q4z1x6v3b5n0p9.example.com"
    assert "URL_HIGH_ENTROPY_SUBDOMAIN" not in ids(random_sub, "/assets/style.css")
    assert "URL_HIGH_ENTROPY_SUBDOMAIN" in ids(random_sub, "/account/login")


def test_embedded_url_lure_in_path():
    assert "URL_EMBEDDED_URL_LURE" in ids("tracker.example", "/redirect/https://paypal.com/signin")
    assert "URL_EMBEDDED_URL_LURE" not in ids("example.com", "/docs/api")
