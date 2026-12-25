"""Coordinate passive lookups, local analysis, and SOC-ready output."""

import asyncio
import os
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import uuid4
from hashlib import sha256
from ipaddress import ip_address

import httpx

from app.config import METRICS, load_settings
from app.dataset_model import dataset_context
from app.engines.analyst import summarize
from app.engines.dom_hunter import domain_key, inspect_html
from app.engines.forensics import lookup_whois_rdap, unknown_registration
from app.engines.heuristics import lexical_findings
from app.engines.keyless_intel import query_keyless_enrichment
from app.engines.legacy_intel import NAMES as LEGACY_PROVIDER_NAMES
from app.engines.provider_http import bounded_lookup
from app.engines.soc_generator import case_exports
from app.engines.threat_intel import query_all_threat_feeds, virustotal_url
from app.historical_intel import SOURCE as HISTORICAL_SOURCE, historical_url_lookup
from app.intel import lookup_snapshot
from app.ioc_store import IOCStore
from app.scoring import VERSION, assess, finding
from app.security import defang_ioc, normalize_target
from app.whitelist import is_whitelisted_domain

PROVIDER_NAMES = {"extended": "Additional providers", "reputation": "External reputation", "virustotal": "VirusTotal", "virustotal_url": "VirusTotal · URL", "abuseipdb": "AbuseIPDB", "threatfox": "ThreatFox", "urlhaus": "URLhaus · host", "urlhaus_url": "URLhaus · URL", **LEGACY_PROVIDER_NAMES}
IP_REPUTATION_SOURCES = {"virustotal", "abuseipdb"}


def recommendations(verdict: str) -> list[dict]:
    guidance = {
        "MALICIOUS": [
            ("P1", "Corroborate and contain", "Verify the exact URL or artifact before blocking it. Hunt for user access in proxy and DNS logs."),
            ("P2", "Assess user exposure", "Check for credential submission or command execution before resetting accounts or isolating endpoints."),
        ],
        "SUSPICIOUS": [
            ("P2", "Open an analyst review", "Check the sender and destination in trusted sources. Review page contents using approved isolation if needed."),
            ("P3", "Hunt for the indicator", "Validate the generated SIEM rule against your schema and run it in audit mode."),
        ],
        "INCONCLUSIVE": [("P3", "Collect missing evidence", "Check source coverage and add email, HTML or gateway evidence if the link needs review.")],
        "LOW_SIGNAL": [("P3", "Review weak signals", "Check the source and scope of each finding before escalating.")],
        "TRUSTED_ROOT": [("INFO", "Check the original link", "If a message linked to a specific page, scan that exact URL for a page-level assessment.")],
        "CLEAN": [("INFO", "Continue monitoring", "The completed reputation check found no listing. Confirm the delivery context before trusting the indicator.")],
    }
    return [{"priority": priority, "category": category, "action": action} for priority, category, action in guidance[verdict]]


def registration_label(whois: dict) -> str:
    days = whois["domain_age_days"]
    if days is None:
        return whois["creation_date"]
    if whois["is_registered_within_24h"]:
        age = "Under 24 hours" if whois["registration_timestamp"] else "Registered today (UTC)"
    else:
        age = f"{days} days"
    return f"{age} ({whois['creation_date']} · {whois['registration_source']})"


def safe_target(target: dict) -> dict:
    host, ip = target["domain"], target["resolved_ip"]
    url = target["url"].split("?", 1)[0]
    defanged = defang_ioc(url, host, ip)
    return {
        "domain": host,
        "resolved_ip": ip,
        "url": defanged["defanged_url"],
        "query_redacted": bool(target["query"]),
        **defanged,
    }


def reputation_coverage(target: dict, feeds: dict, allowlisted: bool) -> dict:
    # For a web URL, a negative IP/host lookup or a limited blocklist cannot cover a specific page.
    address_only = (target["domain"] == target["resolved_ip"] and target["path"] == "/"
                    and not target["query"] and not target["has_fragment"] and urlsplit(target["url"]).port is None)
    if address_only:
        scope = "ip"
        sources = [PROVIDER_NAMES[name] for name in sorted(IP_REPUTATION_SOURCES & feeds.keys())
                   if feeds[name]["scope"] == "ip" and feeds[name]["status"] == "No match"]
    else:
        scope = "url"
        sources = []
        web_risk = feeds.get("webrisk", {})
        if web_risk.get("scope") == "url" and web_risk.get("status") == "No match" and not target["has_fragment"]:
            sources.append(PROVIDER_NAMES["webrisk"])
        vt_url = feeds.get("virustotal_url", {})
        if (
            vt_url.get("scope") == "url"
            and vt_url.get("status") == "No match"
            and vt_url.get("fresh") is True
            and not vt_url.get("query_excluded")
            and not target["has_fragment"]
        ):
            sources.append(PROVIDER_NAMES["virustotal_url"])
    if sources:
        note = f"No match from {', '.join(sources)} for this {scope.upper()}."
    elif allowlisted:
        note = "Exact HTTPS root on the trusted list with confirmed registration. Live reputation was skipped."
    elif target["has_fragment"]:
        note = "The client-side URL fragment was excluded from reputation checks."
    elif scope == "url" and feeds.get("virustotal_url", {}).get("query_excluded"):
        note = "URL query parameters were kept local and excluded from VirusTotal lookup. Live URL reputation remains unverified."
    else:
        note = f"Live {scope.upper()} reputation was unverified. Source details are in the case export."
    return {"scope": scope, "negative_sources": sources, "sufficient_for_no_match": bool(sources),
            "trusted_root": allowlisted, "detail": note}


async def investigate_target(raw_input: str, *, offline: bool = False) -> dict:
    started = time.monotonic()
    settings = load_settings()
    offline = offline or settings.offline
    resolve = os.getenv("PHISHMATRIX_DNS_LOOKUPS") == "1"
    if resolve and not offline:
        try:
            target = await asyncio.wait_for(asyncio.to_thread(normalize_target, raw_input), 3.0)
        except TimeoutError:
            target = normalize_target(raw_input, resolve=False)
            offline = True
    else:
        target = normalize_target(raw_input, resolve=False)
    url, domain, ip = target["url"], target["domain"], target["resolved_ip"]
    findings = lexical_findings(domain, target["path"], target["query"])
    model = dataset_context(target)
    def _local_ioc_lookup():
        try:
            return IOCStore(settings.ioc_db_path).lookup(url=url, domain=domain, ip=ip)
        except Exception:
            return {"status": "Unavailable", "hits": [], "cidr_hits": [], "checked_via": "error"}

    snapshot, historical, local_ioc = await asyncio.gather(
        asyncio.to_thread(lookup_snapshot, url, domain, ip),
        asyncio.to_thread(historical_url_lookup, url),
        asyncio.to_thread(_local_ioc_lookup),
    )
    if historical["labels"]:
        labels = ", ".join(historical["labels"])
        rule = {
            "Historical match": "TI_HISTORICAL_URL",
            "Archived benign match": "TI_HISTORICAL_BENIGN",
            "Conflicting archive labels": "TI_HISTORICAL_CONFLICT",
        }[historical["status"]]
        if target["has_fragment"]:
            rule = "TI_HISTORICAL_FRAGMENT"
        findings.append(finding(
            rule, HISTORICAL_SOURCE,
            f"Archived URL label(s): {labels}. Current activity is unverified."
            + (" The archive lookup excluded the client-side fragment." if target["has_fragment"] else ""),
        ))
    for hit in snapshot["hits"]:
        identifier = {"url": "TI_URL_EXACT", "domain": "TI_DOMAIN", "ip": "TI_IP"}[hit["scope"]]
        findings.append(finding(identifier, hit["source"], f"Exact {hit['scope']} match. Valid until {hit['expires_at']}."))
    for hit in local_ioc.get("hits", []):
        identifier = {"url": "TI_URL_EXACT", "domain": "TI_DOMAIN", "ip": "TI_IP", "hash": "TI_HASH_LISTED"}.get(hit["scope"])
        if identifier:
            findings.append(finding(identifier, hit["source"], f"Local IOC index {hit['scope']} match ({hit['threat_type']})."))
    for chit in local_ioc.get("cidr_hits", []):
        findings.append(finding("TI_FEED_CIDR", chit["source"], f"IP falls in {chit['cidr']} ({chit['threat_type']})."))
    is_allowlist_candidate = (
        all(item.rule_id == "TI_HISTORICAL_BENIGN" for item in findings)
        and not target["has_fragment"] and is_whitelisted_domain(domain, url)
    )
    def _is_ip_literal(host: str) -> bool:
        try:
            ip_address(host)
            return True
        except ValueError:
            return False

    if (
        model
        and model.get("flagged")
        and model.get("score", 0) >= 0.90
        and not _is_ip_literal(domain)
        and not is_allowlist_candidate
        and historical["status"] != "Archived benign match"
    ):
        findings.append(finding(
            "ML_HIGH_RISK_URL",
            "Kaggle URL ML model",
            f"Structural URL risk score {model['score'] * 100:.1f}% (threshold {model['threshold'] * 100:.1f}%).",
        ))

    allowlisted = False
    whois = unknown_registration(domain)
    feeds = {}
    keyless = {"doh": {"status": "Offline"}, "crtsh": {"status": "Offline"}, "asn": {"status": "Offline"}}
    if not offline:
        async with httpx.AsyncClient(timeout=3.0, follow_redirects=False) as client:
            registration = bounded_lookup(lookup_whois_rdap(client, domain), whois, seconds=6.5)

            def reputation():
                return bounded_lookup(query_all_threat_feeds(client, url, domain, ip),
                                      {"reputation": {"status": "Unavailable", "scope": "unknown"}}, seconds=6)

            def keyless_job():
                if not settings.keyless_intel_enabled:
                    return asyncio.sleep(0, result={"doh": {"status": "Disabled"}, "crtsh": {"status": "Disabled"}, "asn": {"status": "Disabled"}})
                return bounded_lookup(query_keyless_enrichment(client, domain, ip, offline=False),
                                      {"doh": {"status": "Unavailable"}, "crtsh": {"status": "Unavailable"}, "asn": {"status": "Unavailable"}}, seconds=5.5)

            if is_allowlist_candidate:
                whois = await registration
                allowlisted = (whois["registration_status"] == "confirmed" and whois["is_newly_registered"] is False
                               and os.getenv("PHISHMATRIX_INCLUDE_ALLOWLIST") != "1")
                if not allowlisted:
                    feeds, keyless = await asyncio.gather(reputation(), keyless_job())
            else:
                whois, feeds, keyless = await asyncio.gather(registration, reputation(), keyless_job())

    doh_info = keyless.get("doh") or {}
    crt_info = keyless.get("crtsh") or {}
    asn_info = keyless.get("asn") or {}
    if doh_info.get("status") == "ok" and not is_allowlist_candidate:
        if not doh_info.get("has_mx"):
            findings.append(finding("TI_DOH_NO_MX", "DoH (DNS)", f"No MX records published for {domain}."))
        if not doh_info.get("has_spf") and not doh_info.get("has_dmarc"):
            findings.append(finding("TI_DOH_NO_SPF_DMARC", "DoH (DNS)", f"Neither SPF nor DMARC found for {domain}."))
    if crt_info.get("status") == "ok":
        if (crt_info.get("recent_cert_count") or 0) >= 8:
            findings.append(finding("TI_CT_HIGH_CHURN", "crt.sh (CT)", f"{crt_info['recent_cert_count']} certs issued in the past 7 days."))
        elif crt_info.get("has_wildcard") and whois.get("is_newly_registered"):
            findings.append(finding("TI_CT_WILDCARD_NEW", "crt.sh (CT)", "Wildcard certificate observed on a newly registered domain."))
    if asn_info.get("status") == "ok" and asn_info.get("asn"):
        findings.append(finding("TI_ASN_HIGH_RISK", "RIPEstat ASN/BGP", f"{asn_info['asn']} · {asn_info.get('prefix') or ''} · {asn_info.get('holder') or 'Unknown holder'}"))

    if whois["is_newly_registered"]:
        identifier = "NRD_24H" if whois["is_registered_within_24h"] else "NRD_30D"
        findings.append(finding(identifier, whois["registration_source"], f"{whois['queried_domain']} · {registration_label(whois)}"))
    if any(code in {"clientHold", "serverHold"} for code in (whois.get("status") or [])):
        findings.append(finding("WHOIS_HOLD_STATUS", whois.get("registration_source") or "WHOIS",
                                f"{whois['queried_domain']} reports hold status: {', '.join(whois.get('status') or [])}."))
    lifespan = whois.get("registration_lifespan_days")
    if whois.get("is_newly_registered") and isinstance(lifespan, int) and lifespan <= 370:
        findings.append(finding("WHOIS_SHORT_LIFESPAN", whois.get("registration_source") or "WHOIS",
                                f"Registration lifespan is {lifespan} days on a newly registered domain."))
    for name, result in feeds.items():
        if name == "urlscan_malicious" and result["status"] == "Recent malicious scan" and not target["has_fragment"]:
            findings.append(finding("TI_URLSCAN_RECENT", PROVIDER_NAMES[name],
                                    "URLScan reported a malicious verdict for this exact final URL in the last seven days."))
        if name == "virustotal_url" and result["status"] == "Weak signal · scored":
            findings.append(finding("TI_VT_URL_WEAK", PROVIDER_NAMES[name],
                                    f"VirusTotal flagged this URL ({result.get('malicious', 0)} malicious, {result.get('suspicious', 0)} suspicious)."))
            continue
        if name == "virustotal" and result["scope"] == "domain" and result["status"] == "Weak signal · scored":
            findings.append(finding("TI_VT_DOMAIN_WEAK", PROVIDER_NAMES[name],
                                    f"VirusTotal flagged this domain ({result.get('malicious', 0)} malicious, {result.get('suspicious', 0)} suspicious)."))
            continue
        if result["status"] != "Match":
            continue
        scope = result["scope"]
        identifier = {"ip": "TI_IP", "domain": "TI_DOMAIN", "url": "TI_URL_EXACT"}.get(scope)
        if identifier:
            findings.append(finding(identifier, PROVIDER_NAMES[name], f"Observed {scope}-level reputation evidence."))

    coverage = reputation_coverage(target, feeds, allowlisted)
    result = assess(findings, coverage_sufficient=coverage["sufficient_for_no_match"], trusted_root=allowlisted)
    verdict = result["verdict"]
    analyst = {"providers": {}}
    if not offline and not allowlisted:
        async with httpx.AsyncClient(timeout=1.8, follow_redirects=False) as client:
            analyst = await bounded_lookup(summarize(client, result), {"providers": {"Summary": "Unavailable"}}, seconds=5)
    if offline:
        coverage["detail"] = "Offline analysis used local URL rules and available IOC indexes. Live reputation and registration were skipped."
    if verdict in {"MALICIOUS", "SUSPICIOUS"}:
        lead = next(item["label"] for item in result["evidence"] if item["points"])
        executive_summary = f"Top finding: {lead}."
    elif verdict == "LOW_SIGNAL":
        executive_summary = f"Findings below the alert threshold. {coverage['detail']}"
    elif verdict == "INCONCLUSIVE":
        if result["risk_score"]:
            prefix = "Findings below the alert threshold."
        elif historical["status"] == "Archived benign match" and not target["has_fragment"]:
            prefix = "The exact URL was labeled benign in the archive."
        else:
            prefix = "No risk points from available checks."
        executive_summary = f"{prefix} {coverage['detail']}"
    else:
        executive_summary = coverage["detail"]
    case_id = str(uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()
    providers = {PROVIDER_NAMES[name]: feed for name, feed in feeds.items()}
    providers.update({f"AI · {name}": {"status": state} for name, state in analyst["providers"].items()})
    providers["Kaggle historical index"] = historical
    providers["Local IOC index"] = {"status": snapshot["status"], "snapshot_at": snapshot.get("snapshot_at")}
    providers["Local IOC SQLite"] = {"status": local_ioc["status"], "checked_via": local_ioc.get("checked_via")}
    providers["DoH (DNS)"] = {"status": doh_info.get("status", "Unavailable")}
    providers["crt.sh (CT)"] = {"status": crt_info.get("status", "Unavailable")}
    providers["RIPEstat ASN/BGP"] = {"status": asn_info.get("status", "Unavailable")}
    providers["RDAP / WHOIS"] = {"status": {"confirmed": "Confirmed", "unavailable": "Unavailable", "not_applicable": "Not applicable"}[whois["registration_status"]]}
    if offline:
        providers["External reputation"] = {"status": "Offline"}
        providers["RDAP / WHOIS"] = {"status": "Offline"}
    elif allowlisted:
        providers["External reputation"] = {"status": "Skipped · trusted root"}
    duration_ms = round((time.monotonic() - started) * 1000)
    METRICS.record_scan("url", verdict, duration_ms)
    target_out = safe_target(target)
    target_out["etld_plus_one"] = domain_key(domain)
    return {
        **result,
        "case_id": case_id,
        "timestamp": timestamp,
        "kind": "url",
        "executive_summary": executive_summary,
        "reputation_coverage": coverage,
        "domain_age": registration_label(whois),
        "registrar": whois["registrar"],
        "target": target_out,
        "summary": result,
        "forensics": {"whois": whois},
        "keyless_intel": keyless,
        "local_ioc_index": local_ioc,
        "providers": providers,
        "dataset_model": model,
        "ai_advisory": analyst.get("advisory"),
        "scan_metadata": {
            "scan_duration_ms": duration_ms,
            "engine_version": VERSION,
            "schema_version": result["schema_version"],
            "mode": "offline" if offline else "passive",
            "whitelist_fast_path": allowlisted,
            "api_credits_used": 0 if allowlisted or offline else None,
        },
        "engines": feeds,
        "recommendations": recommendations(verdict),
        **case_exports(case_id, timestamp, result, "url", host=domain),
    }


async def enrich_email_links(urls: list[str]) -> tuple[list[dict], list[dict]]:
    """Throttled live enrichment for up to 3 unique non-allowlisted links extracted from an email."""
    candidates = []
    seen = set()
    for raw in urls:
        try:
            target = normalize_target(raw, resolve=False)
        except ValueError:
            continue
        if is_whitelisted_domain(target["domain"], target["url"]):
            continue
        if target["url"] in seen:
            continue
        seen.add(target["url"])
        candidates.append(target)
        if len(candidates) == 3:
            break
    if not candidates:
        return [], []

    whois_cache: dict[str, dict] = {}
    rows: list[dict] = []
    extra_findings: list[dict] = []
    try:
        async with asyncio.timeout(12.0):
            async with httpx.AsyncClient(timeout=3.0, follow_redirects=False) as client:
                for target in candidates:
                    url, domain = target["url"], target["domain"]
                    if domain not in whois_cache:
                        whois_cache[domain] = await bounded_lookup(
                            lookup_whois_rdap(client, domain), unknown_registration(domain), seconds=4.5
                        )
                    whois = whois_cache[domain]
                    vt = await bounded_lookup(
                        virustotal_url(client, url),
                        {"status": "Unavailable", "scope": "url"},
                        seconds=4.0,
                    )
                    # Score ONLY live intelligence signals here so local lexical cues aren't double-counted.
                    findings = []
                    if whois["is_newly_registered"]:
                        findings.append(finding("NRD_24H" if whois["is_registered_within_24h"] else "NRD_30D",
                                                whois["registration_source"] or "RDAP", domain))
                    if any(code in {"clientHold", "serverHold"} for code in (whois.get("status") or [])):
                        findings.append(finding("WHOIS_HOLD_STATUS", whois.get("registration_source") or "WHOIS", domain))
                    lifespan = whois.get("registration_lifespan_days")
                    if whois.get("is_newly_registered") and isinstance(lifespan, int) and lifespan <= 370:
                        findings.append(finding("WHOIS_SHORT_LIFESPAN", whois.get("registration_source") or "WHOIS", domain))
                    if vt.get("status") == "Match":
                        findings.append(finding("TI_URL_EXACT", "VirusTotal · URL", "Exact URL flagged malicious."))
                    elif vt.get("status") == "Weak signal · scored":
                        findings.append(finding("TI_VT_URL_WEAK", "VirusTotal · URL", "VirusTotal weak malicious/suspicious signal."))
                    link_score = assess(findings, coverage_sufficient=False)
                    defanged = defang_ioc(url.split("?", 1)[0], domain, target["resolved_ip"])
                    rows.append({
                        "url": defanged["defanged_url"],
                        "domain": domain,
                        "verdict": link_score["verdict"],
                        "risk_score": link_score["risk_score"],
                        "virustotal_url": vt,
                        "whois_source": whois.get("registration_source"),
                        "domain_age_days": whois.get("domain_age_days"),
                    })
    except TimeoutError:
        pass

    malicious_row = next((r for r in rows if r["verdict"] == "MALICIOUS"), None)
    suspicious_row = next((r for r in rows if r["verdict"] == "SUSPICIOUS"), None)
    if malicious_row:
        extra_findings.append({
            "rule_id": "EMAIL_LIVE_MALICIOUS_LINK",
            "source": "VirusTotal · URL / live enrichment",
            "snippet": malicious_row["url"],
            "detail": f"Live check flagged {malicious_row['url']} as MALICIOUS ({malicious_row['risk_score']}/100).",
        })
    elif suspicious_row:
        extra_findings.append({
            "rule_id": "EMAIL_LIVE_SUSPICIOUS_LINK",
            "source": "Live link enrichment",
            "snippet": suspicious_row["url"],
            "detail": f"Live check flagged {suspicious_row['url']} as SUSPICIOUS ({suspicious_row['risk_score']}/100).",
        })
    return rows, extra_findings


def investigate_html(html: str, context: str | None) -> dict:
    started = time.monotonic()
    target = normalize_target(context, resolve=False) if context else None
    page, findings = inspect_html(html, target["url"] if target else None)
    result = assess(findings, coverage_sufficient=False)
    case_id = str(uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()
    return {
        **result,
        "case_id": case_id,
        **case_exports(case_id, timestamp, result, "html", host=target["domain"] if target else None,
                       digest=sha256(html.encode("utf-8")).hexdigest()),
        "timestamp": timestamp,
        "kind": "html",
        "dom_forensics": page,
        "scan_metadata": {"mode": "offline", "scan_duration_ms": round((time.monotonic() - started) * 1000)},
        "target": safe_target(target) if target else {},
        "recommendations": recommendations(result["verdict"]),
    }
