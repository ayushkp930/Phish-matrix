import asyncio
import logging
import os
import re
import threading
import time
from base64 import b64decode, b64encode
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal
from uuid import uuid4

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StringConstraints

from app import orchestrator
from app.config import METRICS, SCHEMA_VERSION, configure_logging, load_settings
from app.email_parser import analyze_raw_email
from app.email_policy import EmailEvidence, email_catalogue
from app.email_report import build_email_pdf
from app.engines.artifacts import inspect_artifact_bytes, normalize_hash
from app.engines.forensics import lookup_whois_rdap, unknown_registration
from app.engines.legacy_intel import malshare_lookup
from app.engines.provider_http import bounded_lookup
from app.engines.rule_pack import build_pack
from app.engines.soc_generator import case_exports
from app.engines.threat_intel import virustotal_file, virustotal_lookup
from app.ioc_store import IOCStore
from app.middleware import WorkbenchMiddleware
from app.orchestrator import investigate_html, investigate_target, registration_label
from app.scoring import VERSION, assess, catalogue, finding
from app.security import HoneypotTrapTriggered, normalize_target, printable
import sync_feeds

load_dotenv()
configure_logging()
LOG = logging.getLogger("phishmatrix")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
STATIC = Path(__file__).resolve().parent.parent / "static"
URL = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2048)]
Text = Annotated[str, StringConstraints(min_length=1, max_length=50000)]
Html = Annotated[str, StringConstraints(min_length=1, max_length=65536)]
Targets = Annotated[list[URL], Field(min_length=1, max_length=8)]


app = FastAPI(
    title="PhishMatrix Evidence Workbench",
    description="Enterprise zero-API-key phishing triage with local SQLite/Bloom IOC index, keyless DoH/RDAP/crt.sh/ASN, and optional VirusTotal v3",
    version=VERSION,
    docs_url=None,
    redoc_url=None,
)
app.add_middleware(WorkbenchMiddleware)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


class ScanRequest(BaseModel):
    offline: bool = False
    url: URL


class WhoisRequest(BaseModel):
    target: URL


class VirusTotalRequest(BaseModel):
    indicator: URL
    type: Literal["auto", "url", "domain", "ip", "hash"] = "auto"


class HashLookupRequest(BaseModel):
    hash: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]


class ArtifactScanRequest(BaseModel):
    filename: Annotated[str, StringConstraints(max_length=180)] = ""
    declared_mime: Annotated[str, StringConstraints(max_length=80)] = ""
    content_base64: Annotated[str, StringConstraints(min_length=1, max_length=1_400_000)]


class IocSyncRequest(BaseModel):
    feeds: list[str] | None = None
    background: bool = False


_SYNC_LOCK = threading.Lock()
_SYNC_STATE: dict = {"in_progress": False, "started_at": None, "last_error": None}


class EmailScanRequest(BaseModel):
    raw_email: Text | None = None
    email: Text | None = None
    email_content: Text | None = None
    include_pdf: bool = False
    enrich_links: bool = False


class HtmlScanRequest(BaseModel):
    html: Html
    url: URL | None = None


class BulkScanRequest(BaseModel):
    offline: bool = False
    urls: Targets | None = None
    indicators: Targets | None = None
    targets: Targets | None = None


def _store() -> IOCStore:
    return IOCStore(load_settings().ioc_db_path)


def _active_whois_api() -> str | None:
    if os.getenv("WHOISXML_API_KEY", "").strip():
        return "whoisxml"
    if os.getenv("IP2WHOIS_API_KEY", "").strip():
        return "ip2whois"
    if os.getenv("APILAYER_WHOIS_API_KEY", "").strip():
        return "apilayer"
    return None


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, exc: RequestValidationError):
    return JSONResponse({"detail": "Invalid scan input or input limit exceeded."}, status_code=422)


@app.exception_handler(HoneypotTrapTriggered)
async def short_deception_response(request: Request, trap: HoneypotTrapTriggered):
    LOG.info("honeypot blocked category=%s", trap.attack_type)
    return JSONResponse(
        {"honeypot_triggered": True, "taunt_title": "LOL 😂 Nice try!", "attack_type": trap.attack_type, "detail": trap.message},
        status_code=418,
    )


@app.get("/health")
async def api_health():
    settings = load_settings()
    try:
        ioc_summary = await asyncio.to_thread(lambda: _store().telemetry())
    except Exception:
        ioc_summary = {"total_iocs": 0, "total_cidrs": 0, "total_kev": 0, "last_synced": None}
    return {
        "status": "online",
        "version": VERSION,
        "schema_version": SCHEMA_VERSION,
        "mode": "offline" if settings.offline else "passive",
        "waf": "active",
        "ioc_db": ioc_summary,
    }


@app.get("/metrics")
async def api_metrics(format: str = "json"):
    if format == "prom":
        return PlainTextResponse(METRICS.to_prometheus(), media_type="text/plain; version=0.0.4")
    return METRICS.snapshot()


@app.get("/api/v1/ioc/status")
async def api_ioc_status():
    tel = await asyncio.to_thread(lambda: _store().telemetry())
    with _SYNC_LOCK:
        tel["sync_in_progress"] = bool(_SYNC_STATE["in_progress"])
        tel["sync_started_at"] = _SYNC_STATE["started_at"]
    return tel


def _run_background_sync(db_path: Path, feeds: list[str] | None, timeout_s: float) -> None:
    try:
        sync_feeds.sync_all(db_path=db_path, feeds=feeds, timeout_s=timeout_s)
        with _SYNC_LOCK:
            _SYNC_STATE["last_error"] = None
    except Exception as err:
        LOG.warning("background feed sync failed: %s", type(err).__name__)
        with _SYNC_LOCK:
            _SYNC_STATE["last_error"] = str(err)[:160]
    finally:
        with _SYNC_LOCK:
            _SYNC_STATE["in_progress"] = False


@app.post("/api/v1/ioc/sync")
async def api_ioc_sync(req: IocSyncRequest | None = None):
    feeds = req.feeds if req else None
    background = bool(req and req.background)
    settings = load_settings()
    if background:
        with _SYNC_LOCK:
            if _SYNC_STATE["in_progress"]:
                return JSONResponse(
                    {"status": "syncing", "started_at": _SYNC_STATE["started_at"]},
                    status_code=202,
                )
            _SYNC_STATE["in_progress"] = True
            _SYNC_STATE["started_at"] = datetime.now(timezone.utc).isoformat()
            _SYNC_STATE["last_error"] = None
            started_at = _SYNC_STATE["started_at"]
        thread = threading.Thread(
            target=_run_background_sync,
            args=(settings.ioc_db_path, feeds, settings.feed_timeout_s),
            daemon=True,
        )
        thread.start()
        return JSONResponse({"status": "syncing", "started_at": started_at}, status_code=202)
    return await asyncio.to_thread(sync_feeds.sync_all, db_path=settings.ioc_db_path, feeds=feeds, timeout_s=settings.feed_timeout_s)


@app.get("/api/v1/kev")
async def api_kev_lookup(q: Annotated[str, Query(min_length=2, max_length=100)]):
    results = await asyncio.to_thread(lambda: _store().kev_search(q))
    return {"query": q, "count": len(results), "results": results}


@app.get("/api/v1/capabilities")
async def api_capabilities():
    settings = load_settings()
    return {
        "mode": "live",
        "version": VERSION,
        "schema_version": SCHEMA_VERSION,
        "zero_key_ready": True,
        "keyless_intel": settings.keyless_intel_enabled,
        "virustotal": bool(os.getenv("VT_API_KEY", "").strip()),
        "vt_share": os.getenv("PHISHMATRIX_VT_SHARE") == "1",
        "vt_url_query_share": os.getenv("PHISHMATRIX_VT_URL_QUERY_SHARE") == "1",
        "vt_submit": os.getenv("PHISHMATRIX_VT_SUBMIT") == "1",
        "whois_api": _active_whois_api(),
        "webrisk": bool(os.getenv("WEBRISK_API_KEY", "").strip()),
        "urlscan": bool(os.getenv("URLSCAN_API_KEY", "").strip()),
        "abuseipdb": bool(os.getenv("ABUSEIPDB_API_KEY", "").strip()),
        "abusech": bool(os.getenv("ABUSECH_AUTH_KEY", "").strip()),
        "malshare": bool(os.getenv("MALSHARE_API_KEY", "").strip()),
        "ai_summary": os.getenv("PHISHMATRIX_AI_SUMMARY") == "1" and any(
            bool(os.getenv(k, "").strip()) for k in ("GROQ_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY")
        ),
        "auth_required_cross_origin": bool(os.getenv("PHISHMATRIX_API_TOKEN", "").strip()),
    }


@app.get("/")
async def serve_ui():
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})


@app.get("/api/v1/rules")
async def detection_catalogue():
    return {"ruleset_version": VERSION, "schema_version": SCHEMA_VERSION, "rules": catalogue() + email_catalogue()}


@app.get("/api/v1/rules/pack.zip")
async def detection_pack():
    return Response(build_pack(), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="PhishMatrix-rules-{VERSION}.zip"',
    })


@app.get("/admin")
@app.get("/.env")
@app.get("/wp-admin")
@app.get("/config.json")
@app.get("/phpmyadmin")
async def decoy_honeypot_routes():
    raise HoneypotTrapTriggered("decoy route probe", "")


async def run_scan(request: Request, url: str, offline: bool = False) -> dict:
    state = request.app.state
    loop = asyncio.get_running_loop()
    if getattr(state, "scan_loop", None) is not loop:
        state.scan_loop = loop
        state.slots = asyncio.Semaphore(8)
    slots = state.slots
    try:
        await asyncio.wait_for(slots.acquire(), 0.5)
    except TimeoutError:
        raise HTTPException(status_code=503, detail="Scan workers are busy. Retry shortly.") from None
    try:
        async with asyncio.timeout(21):
            return await investigate_target(url, offline=offline)
    except HoneypotTrapTriggered:
        raise
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid URL, domain or IP.") from None
    except TimeoutError:
        raise HTTPException(status_code=504, detail="Scan deadline exceeded. Try again shortly.") from None
    finally:
        slots.release()


@app.post("/api/v1/scan")
async def api_scan_url(req: ScanRequest, request: Request):
    return await run_scan(request, req.url, req.offline)


@app.post("/api/v1/whois")
async def api_whois_lookup(req: WhoisRequest):
    started = time.monotonic()
    target = normalize_target(req.target, resolve=False)
    fallback = unknown_registration(target["domain"])
    if fallback["registration_status"] == "not_applicable":
        whois = fallback
    else:
        async with httpx.AsyncClient(timeout=3.5, follow_redirects=False) as client:
            whois = await bounded_lookup(lookup_whois_rdap(client, target["domain"]), fallback, seconds=8.0)
    duration_ms = round((time.monotonic() - started) * 1000)
    METRICS.record_scan("whois", whois["registration_status"].upper(), duration_ms)
    return {
        "kind": "whois",
        "schema_version": SCHEMA_VERSION,
        "case_id": str(uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "domain": target["domain"],
        "domain_age": registration_label(whois),
        "whois": whois,
        "scan_metadata": {"mode": "passive", "scan_duration_ms": duration_ms},
    }


@app.post("/api/v1/virustotal")
async def api_virustotal_lookup(req: VirusTotalRequest):
    started = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
            result = await bounded_lookup(
                virustotal_lookup(client, req.indicator, req.type),
                {"status": "Unavailable", "scope": req.type},
                seconds=10.0,
            )
    except HoneypotTrapTriggered:
        raise
    except ValueError as err:
        raise HTTPException(status_code=422, detail=str(err)) from None
    duration_ms = round((time.monotonic() - started) * 1000)
    METRICS.record_scan("virustotal", result.get("status", "UNKNOWN"), duration_ms)
    return {
        "kind": "virustotal",
        "schema_version": SCHEMA_VERSION,
        "case_id": str(uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "result": result,
        "scan_metadata": {"mode": "passive", "scan_duration_ms": duration_ms},
    }


@app.post("/api/v1/hash-lookup")
async def api_lookup_hash(req: HashLookupRequest):
    started = time.monotonic()
    digest = normalize_hash(req.hash)
    if not digest:
        raise HTTPException(status_code=422, detail="Invalid MD5, SHA-1, or SHA-256 hash.")
    local_ioc = await asyncio.to_thread(lambda: _store().lookup(file_hash=digest))
    async with httpx.AsyncClient(timeout=3.5, follow_redirects=False) as client:
        malshare_res, vt_res = await asyncio.gather(
            bounded_lookup(malshare_lookup(client, digest), {"status": "Unavailable", "scope": "hash"}, seconds=5.0),
            bounded_lookup(virustotal_file(client, digest), {"status": "Unavailable", "scope": "hash"}, seconds=5.0),
        )
    case_id = str(uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()
    findings = []
    if local_ioc.get("hits"):
        for h in local_ioc["hits"]:
            findings.append(finding("TI_HASH_LISTED", h["source"], f"Matched in local IOC index ({h['threat_type']})."))
    if malshare_res["status"] == "Match":
        findings.append(finding("TI_HASH_LISTED", "MalShare", "The exact file digest appears in MalShare. Confirm file behavior before containment."))
    if vt_res["status"] == "Confirmed":
        findings.append(finding("TI_HASH_VT_CONFIRMED", "VirusTotal", f"VirusTotal flagged this hash ({vt_res.get('malicious', 0)}/{vt_res.get('total_engines', 0)} engines)."))
    elif vt_res["status"] == "Match":
        findings.append(finding("TI_HASH_LISTED", "VirusTotal", f"VirusTotal flagged this hash ({vt_res.get('malicious', 0)}/{vt_res.get('total_engines', 0)} engines)."))
    assessment = assess(findings, coverage_sufficient=vt_res["status"] == "No match")
    METRICS.record_scan("hash", assessment["verdict"], round((time.monotonic() - started) * 1000))
    return {
        "provider": "Local IOC + MalShare + VirusTotal",
        "status": vt_res["status"] if vt_res["status"] in {"Confirmed", "Match"} else (local_ioc["status"] if local_ioc["hits"] else malshare_res["status"]),
        **assessment,
        "case_id": case_id,
        "kind": "hash",
        "timestamp": timestamp,
        "target": {"hash": digest},
        "ioc_hits": local_ioc.get("hits", []),
        "providers": {"Local IOC SQLite": {"status": local_ioc["status"]}, "MalShare": malshare_res, "VirusTotal": vt_res},
        "executive_summary": f"Hash triage · Local IOC: {local_ioc['status']} · MalShare: {malshare_res['status']} · VirusTotal: {vt_res['status']}.",
        **case_exports(case_id, timestamp, assessment, "hash", digest=digest),
    }


@app.post("/api/v1/artifact-scan")
async def api_scan_artifact(req: ArtifactScanRequest):
    started = time.monotonic()
    try:
        raw = b64decode(req.content_base64, validate=True)
    except Exception:
        raise HTTPException(status_code=422, detail="Invalid base64 artifact payload.") from None
    if len(raw) > 1024 * 1024:
        raise HTTPException(status_code=413, detail="Artifact exceeds 1 MiB limit.")
    artifact = inspect_artifact_bytes(raw, filename=req.filename, declared_mime=req.declared_mime)
    local_ioc = await asyncio.to_thread(lambda: _store().lookup(file_hash=artifact["sha256"]))
    if not local_ioc["hits"]:
        md5_ioc = await asyncio.to_thread(lambda: _store().lookup(file_hash=artifact["md5"]))
        local_ioc = md5_ioc if md5_ioc["hits"] else local_ioc
    findings = []
    if artifact["mismatch"]:
        findings.append(finding("FILE_MAGIC_MISMATCH", "Magic-byte inspector", artifact["mismatch_reason"]))
    for h in local_ioc.get("hits", []):
        findings.append(finding("TI_HASH_LISTED", h["source"], f"Exact hash matched local IOC feed ({h['threat_type']})."))
    assessment = assess(findings, coverage_sufficient=False)
    case_id = str(uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()
    duration_ms = round((time.monotonic() - started) * 1000)
    METRICS.record_scan("artifact", assessment["verdict"], duration_ms)
    return {
        "kind": "hash",
        "case_id": case_id,
        "timestamp": timestamp,
        **assessment,
        "target": {"hash": artifact["sha256"]},
        "artifact": artifact,
        "ioc_hits": local_ioc.get("hits", []),
        "providers": {"Magic bytes": {"status": "Mismatch" if artifact["mismatch"] else artifact["detected_type"]}, "Local IOC SQLite": {"status": local_ioc["status"]}},
        "executive_summary": artifact["mismatch_reason"] or f"Artifact type detected: {artifact['detected_type']} · Local IOC: {local_ioc['status']}.",
        "scan_metadata": {"mode": "offline", "scan_duration_ms": duration_ms, "schema_version": SCHEMA_VERSION},
        **case_exports(case_id, timestamp, assessment, "hash", digest=artifact["sha256"]),
    }


def _merge_email_enrichment(result: dict, extra_findings: list[dict]) -> dict:
    if not extra_findings:
        return result
    ev = EmailEvidence()
    for row in result["evidence"]:
        extra = {k: v for k, v in row.items() if k not in {"rule_id", "source", "matched_evidence", "points", "detail", "label", "category", "severity", "false_positive_note", "mitre", "score_contribution"}}
        ev.add(row["rule_id"], row["source"], row["matched_evidence"], weight=row["points"], detail=row.get("detail"), **extra)
    for item in extra_findings:
        ev.add(item["rule_id"], item["source"], item["snippet"], detail=item.get("detail"))
    merged = ev.result()
    return {**result, **merged}


@app.post("/email-scan")
@app.post("/api/v1/email-scan")
async def api_scan_email(req: EmailScanRequest):
    started = time.monotonic()
    raw = req.raw_email or req.email or req.email_content
    if not raw or not raw.strip():
        raise HTTPException(status_code=400, detail="Email content cannot be empty.")
    result = await asyncio.to_thread(analyze_raw_email, raw)
    mode = "offline"
    if req.enrich_links:
        urls = [item.get("url", "") for item in result.get("extracted_urls", []) if isinstance(item, dict)]
        if os.getenv("PHISHMATRIX_VT_URL_QUERY_SHARE") == "1":
            raw_links = re.findall(r"https?://[^\s<>\"')]+", raw)
            if raw_links:
                urls = raw_links
        if not urls:
            urls = [u for u in result.get("extracted_urls", []) if isinstance(u, str)]
        enrichment, extra_findings = await orchestrator.enrich_email_links(urls)
        result = _merge_email_enrichment(result, extra_findings)
        result["link_enrichment"] = enrichment
        mode = "passive"
    case_id = str(uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()
    duration_ms = round((time.monotonic() - started) * 1000)
    METRICS.record_scan("email", result["verdict"], duration_ms)
    case = {
        **result,
        "case_id": case_id, "timestamp": timestamp, "kind": "email",
        **case_exports(case_id, timestamp, result, "email", digest=sha256(raw.encode("utf-8")).hexdigest()),
        "scan_metadata": {"mode": mode, "scan_duration_ms": duration_ms, "schema_version": SCHEMA_VERSION},
    }
    if req.include_pdf:
        pdf = await asyncio.to_thread(build_email_pdf, case)
        case["report_pdf"] = b64encode(pdf).decode("ascii")
    return case


@app.post("/api/v1/html-scan")
async def api_scan_html(req: HtmlScanRequest):
    try:
        res = await asyncio.to_thread(investigate_html, req.html, req.url)
        METRICS.record_scan("html", res["verdict"], res["scan_metadata"]["scan_duration_ms"])
        return res
    except HoneypotTrapTriggered:
        raise
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid context URL.") from None


@app.post("/bulk-scan")
@app.post("/api/v1/bulk-scan")
async def api_bulk_scan(req: BulkScanRequest, request: Request):
    started = time.monotonic()
    targets = req.urls or req.indicators or req.targets
    if not targets:
        raise HTTPException(status_code=400, detail="Enter at least one indicator.")

    async def scan_item(index: int, url: str) -> dict:
        try:
            result = await run_scan(request, url, req.offline)
            return {
                "position": index,
                "domain": result["target"]["domain"],
                "indicator": result["target"]["defanged_url"],
                "resolved_ip": result["target"]["resolved_ip"],
                "risk_score": result["risk_score"],
                "verdict": result["verdict"],
                "confidence": result.get("confidence"),
                "summary": result["summary"],
                "domain_age": result["domain_age"],
                "reputation_coverage": result["reputation_coverage"],
                "registration": result["forensics"]["whois"],
            }
        except HoneypotTrapTriggered as trap:
            LOG.info("honeypot blocked category=%s", trap.attack_type)
            return {"position": index, "verdict": "BLOCKED", "honeypot_triggered": True, "detail": trap.message}
        except HTTPException as error:
            return {"position": index, "verdict": "UNAVAILABLE", "detail": error.detail}

    results = await asyncio.gather(*(scan_item(index, url) for index, url in enumerate(targets, 1)))
    duration_ms = round((time.monotonic() - started) * 1000)
    METRICS.record_scan("bulk", "DONE", duration_ms)
    return {
        "kind": "bulk", "schema_version": SCHEMA_VERSION, "case_id": str(uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
        "count": len(results), "results": results,
        "scan_metadata": {"mode": "offline" if req.offline else "passive", "scan_duration_ms": duration_ms, "schema_version": SCHEMA_VERSION},
    }


def cli_report(result: dict) -> str:
    target = result["target"]
    rows = [
        f"PhishMatrix {VERSION} · Zero-Key Enterprise Triage",
        f"Target: {target['defanged_url']}",
        f"eTLD+1: {target.get('etld_plus_one') or target['domain']}",
        f"Domain Age: {result['domain_age']}",
        f"Unified Score: {result['risk_score']}/100 [{result['verdict']}] · Confidence: {result.get('confidence', 'LOW')}",
        f"Case: {result['case_id']}",
        f"Coverage: {result['reputation_coverage']['detail']}",
        "",
        *[f"[{item['rule_id']}] {item['label']} — {item['detail']}" for item in result["evidence"]],
        *[f"{name}: {item['status']}" for name, item in result["providers"].items()],
    ]
    return "\n".join(printable(row, 1000) for row in rows) + "\n"


@app.get("/cli", response_class=PlainTextResponse)
async def kali_terminal_cli(request: Request, url: Annotated[str, Query(min_length=1, max_length=2048)]):
    return cli_report(await run_scan(request, url))


@app.post("/cli", response_class=PlainTextResponse)
async def terminal_scan(req: ScanRequest, request: Request):
    return cli_report(await run_scan(request, req.url, req.offline))
