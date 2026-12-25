"""Atomic CLI & importable sync engine for free/public threat-intel feeds."""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from app.config import load_settings
from app.ioc_store import IOCStore

MAX_FEED_BYTES = 20 * 1024 * 1024
MAX_URLHAUS_BYTES = 64 * 1024 * 1024
MAX_RECORDS_PER_FEED = 50_000

FEED_URLS = {
    "openphish": "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
    "phishing_db_links": "https://phish.co.za/phishing-links-ACTIVE.txt",
    "phishing_db_domains": "https://phish.co.za/phishing-domains-ACTIVE.txt",
    "spamhaus_drop": "https://www.spamhaus.org/drop/drop.txt",
    "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
    "sslbl": "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
}

FEED_META = {
    "openphish": ("OpenPhish", 72),
    "phishing_db_links": ("Phishing.Database Links", 48),
    "phishing_db_domains": ("Phishing.Database Domains", 48),
    "spamhaus_drop": ("Spamhaus DROP", 48),
    "cisa_kev": ("CISA KEV", 168),
    "feodo": ("Feodo Tracker", 48),
    "sslbl": ("SSLBL", 48),
    "urlhaus": ("URLhaus", 48),
    "threatfox": ("ThreatFox", 72),
}


def _download_bytes(url: str, timeout_s: float = 15.0, max_bytes: int = MAX_FEED_BYTES) -> bytes:
    if not url.startswith("https://"):
        raise ValueError("Feed URL must use HTTPS.")
    last_err: Exception | None = None
    for attempt in range(3):
        try:
            with httpx.Client(timeout=httpx.Timeout(timeout_s, connect=5.0), follow_redirects=False) as client:
                with client.stream("GET", url, headers={"Accept-Encoding": "identity", "User-Agent": "PhishMatrix/8.1"}) as resp:
                    resp.raise_for_status()
                    buf = bytearray()
                    for chunk in resp.iter_bytes(32768):
                        buf.extend(chunk)
                        if len(buf) > max_bytes:
                            raise ValueError(f"Feed exceeded {max_bytes // (1024 * 1024)} MiB download cap.")
                    return bytes(buf)
        except (httpx.HTTPError, TimeoutError, OSError) as err:
            last_err = err
            if isinstance(err, httpx.HTTPStatusError) and err.response.status_code in (401, 403, 404, 410):
                raise
            if attempt < 2:
                time.sleep(0.5 * (2 ** attempt))
    raise last_err or RuntimeError("Feed download failed.")


def _parse_url_lines(text: str, threat_type: str, ttl_hours: int) -> list[dict]:
    exp = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()
    out = []
    for line in text.splitlines():
        item = line.strip()
        if not item or item.startswith("#") or not item.startswith(("http://", "https://")) or len(item) > 2048:
            continue
        out.append({"kind": "url", "value": item, "threat_type": threat_type, "confidence": "high", "expires_at": exp})
        if len(out) >= MAX_RECORDS_PER_FEED:
            break
    return out


def _parse_domain_lines(text: str, threat_type: str, ttl_hours: int) -> list[dict]:
    exp = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()
    out = []
    for line in text.splitlines():
        item = line.strip().lower().rstrip(".")
        if not item or item.startswith("#") or "." not in item or "/" in item or " " in item or len(item) > 253:
            continue
        out.append({"kind": "domain", "value": item, "threat_type": threat_type, "confidence": "high", "expires_at": exp})
        if len(out) >= MAX_RECORDS_PER_FEED:
            break
    return out


def _parse_spamhaus_drop(text: str, ttl_hours: int) -> list[dict]:
    exp = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()
    out = []
    for line in text.splitlines():
        body = line.split(";", 1)[0].strip()
        if not body or "/" not in body:
            continue
        out.append({"cidr": body, "threat_type": "drop_netblock", "expires_at": exp})
    return out


def _parse_csv_ips(text: str, threat_type: str, ttl_hours: int, col_hint: str) -> list[dict]:
    exp = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    out = []
    for row in csv.reader(lines):
        if not row:
            continue
        candidate = None
        if len(row) >= 2 and col_hint == "feodo":
            if row[1].strip().lower() == "dst_ip":
                continue
            candidate = row[1].strip()
        elif len(row) >= 2 and col_hint == "sslbl":
            if "dst_ip" in row[1].lower() or "sha1" in row[1].lower():
                continue
            candidate = row[1].strip()
        else:
            candidate = row[0].strip()
        if candidate and ("." in candidate or ":" in candidate):
            try:
                import ipaddress
                ipaddress.ip_address(candidate)
                out.append({"kind": "ip", "value": candidate, "threat_type": threat_type, "confidence": "high", "expires_at": exp})
            except ValueError:
                continue
        if len(out) >= MAX_RECORDS_PER_FEED:
            break
    return out


def _parse_urlhaus_csv(text: str, ttl_hours: int) -> list[dict]:
    exp = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    out = []
    for row in csv.reader(lines):
        if len(row) < 3:
            continue
        url = row[2].strip()
        if url.startswith(("http://", "https://")) and len(url) <= 2048:
            status = row[3].strip().lower() if len(row) > 3 else ""
            if status in ("", "online"):
                out.append({"kind": "url", "value": url, "threat_type": "malware", "confidence": "high", "expires_at": exp})
        if len(out) >= MAX_RECORDS_PER_FEED:
            break
    return out


def _decode_possible_zip(raw: bytes) -> str:
    if raw[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            name = next((n for n in zf.namelist() if n.endswith(".csv")), None)
            if not name:
                return ""
            return zf.read(name).decode("utf-8", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _parse_threatfox_csv(raw: bytes, ttl_hours: int) -> list[dict]:
    text = _decode_possible_zip(raw)
    exp = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    out = []
    for row in csv.reader(lines):
        if len(row) < 4:
            continue
        ioc = row[2].strip().strip('"')
        ioc_type = row[3].strip().strip('"').lower()
        if ioc_type == "url" and ioc.startswith(("http://", "https://")):
            out.append({"kind": "url", "value": ioc, "threat_type": "c2_url", "confidence": "high", "expires_at": exp})
        elif ioc_type == "domain":
            out.append({"kind": "domain", "value": ioc, "threat_type": "c2_domain", "confidence": "high", "expires_at": exp})
        elif ioc_type in ("ip:port", "ip"):
            host = ioc.rsplit(":", 1)[0].strip("[]")
            try:
                import ipaddress
                ipaddress.ip_address(host)
                out.append({"kind": "ip", "value": host, "threat_type": "c2_ip", "confidence": "high", "expires_at": exp})
            except ValueError:
                pass
        elif "sha256" in ioc_type or "md5" in ioc_type or "sha1" in ioc_type:
            out.append({"kind": "hash", "value": ioc.lower(), "threat_type": "malware_hash", "confidence": "high", "expires_at": exp})
        if len(out) >= MAX_RECORDS_PER_FEED:
            break
    return out


def sync_all(
    *,
    db_path: str | Path | None = None,
    feeds: list[str] | None = None,
    local_files: dict[str, Path] | None = None,
    timeout_s: float = 15.0,
) -> dict:
    settings = load_settings()
    store = IOCStore(db_path or settings.ioc_db_path)
    chosen = feeds or ["openphish", "phishing_db_links", "spamhaus_drop", "cisa_kev", "feodo", "sslbl", "urlhaus", "threatfox"]
    files = local_files or {}
    auth_key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
    results = {}

    for feed_id in chosen:
        if feed_id not in FEED_META:
            results[feed_id] = {"status": "unknown_feed", "count": 0, "detail": "Unsupported feed ID"}
            continue
        label, ttl = FEED_META[feed_id]
        url = FEED_URLS.get(feed_id, "")
        try:
            local = files.get(feed_id)
            if feed_id == "urlhaus" and not local:
                if not auth_key:
                    msg = "Free Auth-Key required from auth.abuse.ch (or pass --urlhaus-file)."
                    store.record_feed_status(label, "auth_required", msg, url="https://auth.abuse.ch/", ttl_hours=ttl)
                    results[feed_id] = {"status": "auth_required", "count": 0, "detail": msg}
                    continue
                url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
            elif feed_id == "threatfox" and not local:
                if not auth_key:
                    msg = "Free Auth-Key required from auth.abuse.ch (or pass --threatfox-file)."
                    store.record_feed_status(label, "auth_required", msg, url="https://auth.abuse.ch/", ttl_hours=ttl)
                    results[feed_id] = {"status": "auth_required", "count": 0, "detail": msg}
                    continue
                url = f"https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/full.csv.zip"

            cap = MAX_URLHAUS_BYTES if feed_id == "urlhaus" else MAX_FEED_BYTES
            raw = local.read_bytes() if local else _download_bytes(url, timeout_s=timeout_s, max_bytes=cap)
            if feed_id == "openphish":
                count = store.replace_feed(label, _parse_url_lines(raw.decode("utf-8", errors="replace"), "phishing", ttl), ttl_hours=ttl, status="ok", url=url)
            elif feed_id == "phishing_db_links":
                count = store.replace_feed(label, _parse_url_lines(raw.decode("utf-8", errors="replace"), "phishing", ttl), ttl_hours=ttl, status="ok", url=url)
            elif feed_id == "phishing_db_domains":
                count = store.replace_feed(label, _parse_domain_lines(raw.decode("utf-8", errors="replace"), "phishing", ttl), ttl_hours=ttl, status="ok", url=url)
            elif feed_id == "spamhaus_drop":
                count = store.replace_cidrs(label, _parse_spamhaus_drop(raw.decode("utf-8", errors="replace"), ttl), ttl_hours=ttl, status="ok", url=url)
            elif feed_id == "cisa_kev":
                payload = json.loads(raw.decode("utf-8"))
                count = store.replace_kev(payload.get("vulnerabilities") or [], ttl_hours=ttl, status="ok", url=url)
            elif feed_id == "feodo":
                count = store.replace_feed(label, _parse_csv_ips(raw.decode("utf-8", errors="replace"), "botnet_c2", ttl, "feodo"), ttl_hours=ttl, status="ok", url=url)
            elif feed_id == "sslbl":
                count = store.replace_feed(label, _parse_csv_ips(raw.decode("utf-8", errors="replace"), "ssl_blacklist", ttl, "sslbl"), ttl_hours=ttl, status="ok", url=url)
            elif feed_id == "urlhaus":
                count = store.replace_feed(label, _parse_urlhaus_csv(_decode_possible_zip(raw), ttl), ttl_hours=ttl, status="ok", url="https://urlhaus-api.abuse.ch/")
            elif feed_id == "threatfox":
                count = store.replace_feed(label, _parse_threatfox_csv(raw, ttl), ttl_hours=ttl, status="ok", url="https://threatfox-api.abuse.ch/")
            else:
                count = 0
            results[feed_id] = {"status": "ok", "count": count, "detail": f"Synced {count} records"}
        except Exception as err:
            msg = str(err).replace(auth_key, "[redacted]") if auth_key else str(err)
            if isinstance(err, httpx.HTTPStatusError) and err.response.status_code in (404, 410):
                status = "retired_or_moved"
            elif isinstance(err, httpx.HTTPStatusError) and err.response.status_code == 401:
                status = "auth_required"
            else:
                status = "unavailable"
            store.record_feed_status(label, status, msg[:200], url=url.split(auth_key)[0] if auth_key else url, ttl_hours=ttl)
            results[feed_id] = {"status": status, "count": 0, "detail": msg[:200]}

    return {"feeds": results, "telemetry": store.telemetry()}


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync free/public threat intelligence feeds into local SQLite IOC index.")
    parser.add_argument("--all", action="store_true", help="Sync all supported feeds.")
    parser.add_argument("--feed", action="append", choices=sorted(FEED_META.keys()), help="Specific feed ID to sync.")
    parser.add_argument("--db", type=Path, help="SQLite IOC DB path (default: PHISHMATRIX_IOC_DB or ioc_index.db).")
    parser.add_argument("--openphish-file", type=Path)
    parser.add_argument("--spamhaus-file", type=Path)
    parser.add_argument("--kev-file", type=Path)
    parser.add_argument("--feodo-file", type=Path)
    parser.add_argument("--sslbl-file", type=Path)
    parser.add_argument("--urlhaus-file", type=Path)
    parser.add_argument("--threatfox-file", type=Path)
    parser.add_argument("--json", action="store_true", help="Emit JSON summary.")
    args = parser.parse_args()

    local_files = {
        k: v
        for k, v in {
            "openphish": args.openphish_file,
            "spamhaus_drop": args.spamhaus_file,
            "cisa_kev": args.kev_file,
            "feodo": args.feodo_file,
            "sslbl": args.sslbl_file,
            "urlhaus": args.urlhaus_file,
            "threatfox": args.threatfox_file,
        }.items()
        if v is not None
    }
    chosen = args.feed if args.feed else (list(local_files.keys()) if (local_files and not args.all) else None)
    summary = sync_all(db_path=args.db, feeds=chosen, local_files=local_files)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        for fid, info in summary["feeds"].items():
            print(f"[{info['status']}] {fid}: {info['count']} — {info['detail']}")
        tel = summary["telemetry"]
        print(f"DB={tel['db_path']} IOCs={tel['total_iocs']} CIDRs={tel['total_cidrs']} KEV={tel['total_kev']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
