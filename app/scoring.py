"""Versioned evidence rules, family-capped scoring, and v2.0 explainability."""

from dataclasses import asdict, dataclass

VERSION = "8.1.0"
SCHEMA_VERSION = "2.0"
RULES = {
    "NRD_24H": ("New domain · under 24 hours", "registration", 40, "T1583.001"),
    "NRD_30D": ("New domain · up to 30 days", "registration", 35, "T1583.001"),
    "WHOIS_HOLD_STATUS": ("Domain registration carries a hold status", "registration", 25, "T1583.001"),
    "WHOIS_SHORT_LIFESPAN": ("Newly registered domain with a short lifespan", "registration", 10, None),
    "BRAND_CONFUSABLE": ("Visually confusable brand domain", "lexical", 28, "T1566.002"),
    "BRAND_LOOKALIKE": ("Brand lookalike domain", "lexical", 22, "T1566.002"),
    "BRAND_LURE": ("Brand name with a credential lure", "lexical", 20, "T1566.002"),
    "PUNYCODE_LABEL": ("Internationalized domain label", "lexical", 0, None),
    "RISKY_SUFFIX": ("Frequently abused domain suffix", "lexical", 8, None),
    "HOSTED_TENANT": ("Shared hosting tenant", "lexical", 0, None),
    "URL_BRAND_SUBDOMAIN": ("Brand name in an unrelated subdomain", "lexical", 28, "T1566.002"),
    "URL_IP_LOGIN": ("Numeric address with a sign-in path", "lexical", 25, "T1566.002"),
    "URL_OFFSITE_REDIRECT": ("Sign-in URL carries an off-site redirect destination", "lexical", 8, None),
    "URL_SHARED_TENANT_LURE": ("Shared-hosting tenant name combines a brand and sign-in lure", "lexical", 26, "T1566.002"),
    "URL_SHORTENER": ("URL shortener hides the final destination", "lexical", 8, None),
    "URL_DYNAMIC_DNS": ("Dynamic DNS or ephemeral tunnel hostname", "lexical", 18, "T1583.001"),
    "URL_RISKY_PAYLOAD": ("URL links directly to a risky executable or package", "lexical", 20, "T1204.002"),
    "URL_HIGH_ENTROPY_SUBDOMAIN": ("High-entropy subdomain paired with a credential lure", "lexical", 14, "T1566.002"),
    "URL_EMBEDDED_URL_LURE": ("Path embeds an external URL with a lure", "lexical", 16, "T1566.002"),
    "URL_AT_AUTHORITY": ("URL contains @ authority obfuscation", "lexical", 24, "T1566.002"),
    "ML_HIGH_RISK_URL": ("Local URL ML model flagged high phishing/defacement risk", "lexical", 12, None),
    "TI_HASH_LISTED": ("Exact hash listed in MalShare, local IOC feed, or VirusTotal", "file_reputation", 35, None),
    "TI_HASH_VT_CONFIRMED": ("File hash flagged by multiple VirusTotal engines", "file_reputation", 70, "T1204"),
    "TI_URL_EXACT": ("Current exact URL reputation match", "url_reputation", 75, "T1566.002"),
    "TI_VT_URL_WEAK": ("Weak malicious or suspicious URL signal on VirusTotal", "url_reputation", 30, "T1566.002"),
    "TI_URLSCAN_RECENT": ("Recent malicious scan of the exact URL", "url_reputation", 40, "T1566.002"),
    "TI_HISTORICAL_URL": ("Historical dataset URL match", "historical", 30, None),
    "TI_HISTORICAL_BENIGN": ("Exact URL labeled benign in the historical dataset", "historical", 0, None),
    "TI_HISTORICAL_CONFLICT": ("Exact URL has conflicting historical labels", "historical", 0, None),
    "TI_HISTORICAL_FRAGMENT": ("Historical match for the URL without its fragment", "historical", 0, None),
    "TI_DOMAIN": ("Domain reputation match", "domain_reputation", 35, None),
    "TI_VT_DOMAIN_WEAK": ("Weak malicious or suspicious domain signal on VirusTotal", "domain_reputation", 15, None),
    "TI_IP": ("IP reputation match", "infrastructure", 12, None),
    "TI_FEED_CIDR": ("IP falls inside a Spamhaus DROP/EDROP netblock", "infrastructure", 35, "T1583.003"),
    "TI_KEV_CONTEXT": ("Related product appears in CISA KEV catalog", "infrastructure", 0, None),
    "TI_DOH_NO_MX": ("Domain publishes no MX records", "dns_posture", 0, None),
    "TI_DOH_NO_SPF_DMARC": ("Domain lacks both SPF and DMARC policies", "dns_posture", 0, None),
    "TI_CT_HIGH_CHURN": ("High recent certificate issuance churn in crt.sh", "infrastructure", 10, None),
    "TI_CT_WILDCARD_NEW": ("Recent wildcard TLS certificate observed", "infrastructure", 0, None),
    "TI_ASN_HIGH_RISK": ("Hosting ASN/BGP context observed", "infrastructure", 0, None),
    "HTML_CROSS_ORIGIN_FORM": ("Credential form posts to a different domain", "artifact", 45, "T1056"),
    "HTML_CLIPBOARD_CONTEXT": ("Clipboard and command guidance present", "artifact", 0, None),
    "HTML_SUBMIT_OVERRIDE": ("Submit control changes credential destination", "artifact", 45, "T1056"),
    "HTML_CLIPBOARD_EXEC": ("Verification prompt copies a shell command", "artifact", 55, "T1204.004"),
    "HTML_LINK_MISMATCH": ("Displayed domain differs from link destination", "artifact", 28, "T1566.002"),
    "HTML_WEBHOOK_FORM": ("Credential form posts to a messaging endpoint", "artifact", 55, "T1056"),
    "HTML_INSECURE_PASSWORD": ("Password submitted over HTTP", "artifact", 25, None),
    "HTML_CREDENTIAL_FORM_REDIRECT": ("HTML base changes a credential form destination", "artifact", 45, "T1056"),
    "HTML_PASSWORD_QUERY": ("Password form explicitly uses GET", "artifact", 18, None),
    "HTML_PASSWORD_MAILTO": ("Credential form targets an email client", "artifact", 35, "T1056"),
    "HTML_OTP_CROSS_ORIGIN": ("One-time code form posts to a different site", "artifact", 30, "T1056"),
    "HTML_EXTERNAL_REFRESH": ("Rapid refresh routes to another site", "artifact", 0, None),
    "HTML_HIDDEN_DOM": ("Hidden DOM container holds lure text", "artifact", 12, "T1027"),
    "HTML_DATA_URI_LURE": ("data: or base64 URI carries embedded HTML lure", "artifact", 35, "T1027"),
    "HTML_OBFUSCATED_JS": ("Inline script combines obfuscation indicators", "artifact", 28, "T1027"),
    "EMAIL_DOUBLE_EXTENSION": ("Attachment has a misleading double extension", "attachment", 34, "T1036.007"),
    "EMAIL_ACTIVE_ATTACHMENT": ("Attachment name has an executable or script extension", "attachment", 25, "T1566.001"),
    "EMAIL_ARCHIVE_LURE": ("Archive attachment accompanies an urgent document subject", "attachment", 12, None),
    "EMAIL_BIDI_FILENAME": ("Attachment name contains bidirectional override characters", "attachment", 28, "T1036"),
    "EMAIL_MAGIC_BYTES_MISMATCH": ("Attachment content magic bytes mismatch its extension or MIME", "attachment", 35, "T1036.008"),
    "EMAIL_RECEIVED_DELAY_ANOMALY": ("Received header chain shows abnormal delay or time skew", "email", 10, None),
    "EMAIL_RECEIVED_FORGED_HOP": ("Received header contains anomalous or private-only hop", "email", 0, None),
    "EMAIL_MSGID_MISMATCH": ("Message-ID domain differs from sender domain", "email", 0, None),
    "EMAIL_REPLY_TO": ("Reply-To uses a different domain", "email", 0, None),
    "EMAIL_REPLY_TO_CORROBORATED": ("External Reply-To accompanies deceptive or listed links", "email", 12, None),
    "EMAIL_ARCHIVED_THREAT": ("Email link matches an archived threat URL", "email", 10, "T1566.002"),
    "EMAIL_LINK_IMPERSONATION": ("Email link points to a lookalike or deceptive brand host", "email", 28, "T1566.002"),
    "EMAIL_ATTACHED_MESSAGE": ("Separate email attached to the message", "email", 0, None),
    "EMAIL_CREDENTIAL_DEADLINE": ("Urgent credential or account deadline", "email", 20, "T1566"),
    "EMAIL_CREDENTIAL_REPLY": ("Message asks the recipient to send a password or one-time code", "email", 35, "T1566"),
    "EMAIL_ENVELOPE": ("From differs from envelope domain", "email", 0, None),
    "EMAIL_LINK_MISMATCH": ("Email link label differs from destination", "email", 28, "T1566.002"),
    "EMAIL_AUTH_CLAIM": ("Authentication-Results contains a failure claim", "email", 0, None),
    "FILE_MAGIC_MISMATCH": ("Artifact bytes do not match declared filename or MIME type", "file_reputation", 35, "T1036.008"),
}
ANALYST_NOTES = {
    "NRD_24H": "Newly registered domains are common in phishing; verify legitimate ownership before allowing.",
    "NRD_30D": "Verify business justification and sender history for domains under 30 days old.",
    "TI_URL_EXACT": "Corroborate feed entry timestamp and proxy logs before blocking.",
    "TI_FEED_CIDR": "Spamhaus DROP/EDROP lists hijacked or cybercrime netblocks; verify shared hosting exposure.",
    "HTML_DATA_URI_LURE": "Phishing kits use data: HTML URIs to bypass gateway URL scanners.",
    "HTML_OBFUSCATED_JS": "Minified libraries rarely combine eval/Function with atob/fromCharCode.",
    "EMAIL_MAGIC_BYTES_MISMATCH": "File bytes contradict the claimed type — quarantine and inspect safely.",
    "FILE_MAGIC_MISMATCH": "Magic-byte spoofing is a high-signal malware delivery technique.",
    "ML_HIGH_RISK_URL": "High-confidence structural ML flag (>= 0.90); corroborate with live reputation and registration age.",
}
CAPS = {
    "file_reputation": 70,
    "historical": 30,
    "lexical": 30,
    "registration": 50,
    "domain_reputation": 40,
    "infrastructure": 35,
    "dns_posture": 10,
    "email": 48,
    "artifact": 75,
    "attachment": 55,
    "url_reputation": 75,
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    label: str
    category: str
    points: int
    source: str
    detail: str
    mitre: str | None


def finding(rule_id: str, source: str, detail: str) -> Finding:
    label, category, points, mitre = RULES[rule_id]
    return Finding(rule_id, label, category, points, source, detail, mitre)


def catalogue() -> list[dict]:
    return [
        {**asdict(finding(rule_id, "", "")), "analyst_note": ANALYST_NOTES.get(rule_id, "Validate context with independent telemetry.")}
        for rule_id in RULES
    ]


def assess(findings: list[Finding], *, coverage_sufficient: bool, trusted_root: bool = False) -> dict:
    observed: dict[tuple[str, str], Finding] = {}
    for match in findings:
        observed.setdefault((match.rule_id, match.source), match)
    evidence = sorted(observed.values(), key=lambda item: -item.points)
    totals: dict[str, int] = {}
    rule_ids = {item.rule_id for item in evidence}
    for rule_id in sorted(rule_ids):
        _, category, points, _ = RULES[rule_id]
        totals[category] = min(CAPS[category], totals.get(category, 0) + points)
    totals = {category: points for category, points in totals.items() if points}
    strong = bool(rule_ids & {"TI_URL_EXACT", "TI_HASH_VT_CONFIRMED"})
    contributed = sum(totals.values())
    score = min(100 if strong else 69, contributed)
    verdict = (
        "MALICIOUS" if score >= 70 else
        "SUSPICIOUS" if score >= 25 else
        "INCONCLUSIVE" if not coverage_sufficient and not (trusted_root and score == 0) else
        "LOW_SIGNAL" if score else
        "TRUSTED_ROOT" if trusted_root else "CLEAN"
    )
    provenance = sorted({item.source for item in evidence if item.source})
    if strong or (score >= 50 and len(provenance) >= 2) or (trusted_root and score == 0):
        confidence = "HIGH"
    elif score >= 25 or coverage_sufficient or len(provenance) >= 2:
        confidence = "MEDIUM"
    else:
        confidence = "LOW"
    evidence_rows = [
        {
            **asdict(item),
            "analyst_note": ANALYST_NOTES.get(item.rule_id, "Review supporting evidence and delivery context before action."),
            "evidence_provenance": item.source or "Local rule engine",
        }
        for item in evidence
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "risk_score": score,
        "verdict": verdict,
        "confidence": confidence,
        "provenance": provenance,
        "triggers": [f"{item.label} · {item.detail}" for item in evidence if item.points],
        "mitre_techniques": [{"id": technique} for technique in sorted({item.mitre for item in evidence if item.mitre})],
        "evidence": evidence_rows,
        "contributions": totals,
        "uncapped_total": sum(item.points for item in evidence),
        "score_capped": score < sum(item.points for item in evidence),
    }
