import base64
from email.message import EmailMessage

from app.email_parser import analyze_raw_email
from app.engines.dom_hunter import inspect_html


def test_artifact_magic_bytes_and_mismatch():
    from app.engines.artifacts import inspect_artifact_bytes, normalize_hash

    assert normalize_hash("SHA256: " + "A" * 64) == "a" * 64
    assert normalize_hash("not-a-hash") is None

    pe_bytes = b"MZ\x90\x00\x03\x00\x00\x00fake-pe-header"
    res = inspect_artifact_bytes(pe_bytes, filename="invoice.pdf", declared_mime="application/pdf")
    assert res["detected_type"] == "pe_executable"
    assert res["mismatch"] is True
    assert len(res["sha256"]) == 64 and len(res["md5"]) == 32

    pdf_bytes = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n"
    ok = inspect_artifact_bytes(pdf_bytes, filename="invoice.pdf", declared_mime="application/pdf")
    assert ok["detected_type"] == "pdf"
    assert ok["mismatch"] is False


def test_html_hidden_dom_data_uri_and_obfuscated_js():
    hidden = '<div style="display:none;font-size:0">Verify your password and banking account immediately to prevent suspension.</div>'
    _, h_findings = inspect_html(hidden, "https://portal.example/")
    assert any(f.rule_id == "HTML_HIDDEN_DOM" for f in h_findings)

    data_lure = '<a href="data:text/html;base64,PGZvcm0+PGlucHV0IHR5cGU9cGFzc3dvcmQ+PC9mb3JtPg==">Open Statement</a>'
    _, d_findings = inspect_html(data_lure, "https://portal.example/")
    assert any(f.rule_id == "HTML_DATA_URI_LURE" for f in d_findings)

    obf = "<script>eval(atob('YWxlcnQoMSk=' + String.fromCharCode(65,66,67)));</script>"
    _, o_findings = inspect_html(obf, "https://portal.example/")
    assert any(f.rule_id == "HTML_OBFUSCATED_JS" for f in o_findings)

    # Normal harmless script should not trigger obfuscation
    normal = "<script>console.log('hello');</script>"
    _, n_findings = inspect_html(normal, "https://portal.example/")
    assert not any(f.rule_id == "HTML_OBFUSCATED_JS" for f in n_findings)


def test_email_received_hop_chain_delay_msgid_and_magic_bytes():
    msg = EmailMessage()
    msg["From"] = "billing@vendor.example"
    msg["Reply-To"] = "billing@vendor.example"
    msg["Return-Path"] = "<bounce@vendor.example>"
    msg["Message-ID"] = "<abc123@other-mailer.example>"
    # Intentionally large 36h backward/forward delay anomaly across Received hops
    msg["Received"] = "from mx1.vendor.example (mx1.vendor.example [198.51.100.1]) by gateway.corp.example; Tue, 22 Dec 2026 12:00:00 +0000"
    msg.add_header("Received", "from sender.local (unknown [10.0.0.5]) by mx1.vendor.example; Sun, 20 Dec 2026 12:00:00 +0000")
    msg["Subject"] = "Invoice attached"
    msg.set_content("Please see attached invoice.")
    # Executable magic bytes disguised as .pdf!
    msg.add_attachment(b"MZ\x90\x00\x03\x00\x00\x00payload", maintype="application", subtype="pdf", filename="statement.pdf")

    res = analyze_raw_email(msg.as_string())
    ev_ids = {r["rule_id"] for r in res["evidence"]}
    assert "EMAIL_MAGIC_BYTES_MISMATCH" in ev_ids
    assert "EMAIL_RECEIVED_DELAY_ANOMALY" in ev_ids
    assert res["hop_chain"] and len(res["hop_chain"]) == 2
    assert res["alignment_matrix"]["message_id_domain"] == "other-mailer.example"
    assert res["alignment_matrix"]["from_domain"] == "vendor.example"
