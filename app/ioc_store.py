"""SQLite (WAL) + in-memory Bloom/CIDR Local IOC Index for zero-API-key threat intel."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

VALID_KINDS = {"url", "domain", "ip", "hash"}
BLOOM_BITS = 262_144  # 32 KiB in RAM
BLOOM_HASHES = 4


class BloomFilter:
    """Compact pure-Python Bloom filter for O(1) negative IOC checks."""

    def __init__(self, bits: int = BLOOM_BITS, k: int = BLOOM_HASHES) -> None:
        self.bits = bits
        self.k = k
        self._arr = bytearray((bits + 7) // 8)
        self.count = 0

    def _positions(self, key: str):
        digest = hashlib.blake2b(key.encode("utf-8", errors="ignore"), digest_size=16).digest()
        h1 = int.from_bytes(digest[:8], "big")
        h2 = int.from_bytes(digest[8:], "big") | 1
        for i in range(self.k):
            yield (h1 + i * h2) % self.bits

    def add(self, key: str) -> None:
        for pos in self._positions(key):
            self._arr[pos >> 3] |= 1 << (pos & 7)
        self.count += 1

    def might_contain(self, key: str) -> bool:
        return all((self._arr[pos >> 3] & (1 << (pos & 7))) != 0 for pos in self._positions(key))


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _norm_key(kind: str, value: str) -> str:
    clean = value.strip()
    if kind in {"domain", "hash"}:
        return clean.lower().rstrip(".")
    if kind == "ip":
        return str(ipaddress.ip_address(clean))
    return clean


class IOCStore:
    """Atomic, TTL-aware SQLite IOC store fronted by a Bloom filter and CIDR cache."""

    def __init__(self, db_path: str | Path = "ioc_index.db") -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self._bloom = BloomFilter()
        self._cidrs: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, str, str]] = []
        self._cache_sig: tuple[int, int] | None = None
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS iocs (
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    source TEXT NOT NULL,
                    threat_type TEXT NOT NULL DEFAULT 'phishing',
                    confidence TEXT NOT NULL DEFAULT 'medium',
                    first_seen TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    PRIMARY KEY (kind, value, source)
                );
                CREATE INDEX IF NOT EXISTS idx_iocs_expires ON iocs(expires_at);

                CREATE TABLE IF NOT EXISTS cidrs (
                    cidr TEXT NOT NULL,
                    source TEXT NOT NULL,
                    threat_type TEXT NOT NULL DEFAULT 'drop_netblock',
                    expires_at TEXT NOT NULL,
                    PRIMARY KEY (cidr, source)
                );

                CREATE TABLE IF NOT EXISTS kev (
                    cve_id TEXT PRIMARY KEY,
                    vendor TEXT NOT NULL,
                    product TEXT NOT NULL,
                    vulnerability_name TEXT NOT NULL,
                    date_added TEXT,
                    due_date TEXT,
                    ransomware_use TEXT,
                    expires_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS feed_state (
                    feed TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    last_synced TEXT,
                    record_count INTEGER NOT NULL DEFAULT 0,
                    ttl_hours REAL NOT NULL DEFAULT 24,
                    detail TEXT NOT NULL DEFAULT '',
                    url TEXT NOT NULL DEFAULT ''
                );
                """
            )
        finally:
            conn.close()

    def _ensure_cache(self) -> None:
        try:
            stat = self.db_path.stat()
            wal = self.db_path.with_name(self.db_path.name + "-wal")
            wal_mtime = wal.stat().st_mtime_ns if wal.exists() else 0
            sig = (stat.st_mtime_ns ^ wal_mtime, stat.st_size + (wal.stat().st_size if wal.exists() else 0))
        except OSError:
            return
        if self._cache_sig == sig:
            return
        now_iso = _utc_now().isoformat()
        bloom = BloomFilter()
        cidrs = []
        conn = self._connect()
        try:
            for row in conn.execute("SELECT kind, value FROM iocs WHERE expires_at > ?", (now_iso,)):
                bloom.add(f"{row['kind']}:{row['value']}")
            for row in conn.execute("SELECT cidr, source, threat_type, expires_at FROM cidrs WHERE expires_at > ?", (now_iso,)):
                try:
                    cidrs.append((ipaddress.ip_network(row["cidr"], strict=False), row["source"], row["threat_type"], row["expires_at"]))
                except ValueError:
                    continue
        finally:
            conn.close()
        self._bloom = bloom
        self._cidrs = cidrs
        self._cache_sig = sig

    def replace_feed(
        self,
        source: str,
        records: list[dict],
        *,
        ttl_hours: float = 24.0,
        status: str = "ok",
        detail: str = "",
        url: str = "",
    ) -> int:
        now = _utc_now()
        now_iso = now.isoformat()
        prepared: dict[tuple[str, str], tuple] = {}
        for rec in records:
            kind = str(rec.get("kind", "")).lower()
            if kind not in VALID_KINDS:
                raise ValueError(f"Invalid IOC kind: {kind}")
            raw_val = rec.get("value")
            if not isinstance(raw_val, str) or not raw_val.strip():
                raise ValueError("IOC value must be a non-empty string.")
            value = _norm_key(kind, raw_val)
            expires = str(rec.get("expires_at") or (now + timedelta(hours=ttl_hours)).isoformat())
            if expires <= now_iso:
                continue
            prepared[(kind, value)] = (
                kind,
                value,
                source,
                str(rec.get("threat_type") or "phishing")[:64],
                str(rec.get("confidence") or "medium")[:24],
                str(rec.get("first_seen") or now_iso),
                expires,
                json.dumps(rec.get("metadata") or {}, ensure_ascii=True)[:512],
            )
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM iocs WHERE source = ?", (source,))
                if prepared:
                    conn.executemany(
                        "INSERT INTO iocs(kind, value, source, threat_type, confidence, first_seen, expires_at, metadata_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        list(prepared.values()),
                    )
                conn.execute("DELETE FROM iocs WHERE expires_at <= ?", (now_iso,))
                conn.execute(
                    "INSERT INTO feed_state(feed, status, last_synced, record_count, ttl_hours, detail, url) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(feed) DO UPDATE SET status=excluded.status, last_synced=excluded.last_synced, "
                    "record_count=excluded.record_count, ttl_hours=excluded.ttl_hours, detail=excluded.detail, url=excluded.url",
                    (source, status, now_iso, len(prepared), float(ttl_hours), detail[:240], url[:300]),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._cache_sig = None
        return len(prepared)

    def replace_cidrs(
        self,
        source: str,
        entries: list[dict],
        *,
        ttl_hours: float = 24.0,
        status: str = "ok",
        detail: str = "",
        url: str = "",
    ) -> int:
        now = _utc_now()
        now_iso = now.isoformat()
        prepared: dict[str, tuple] = {}
        for item in entries:
            net = ipaddress.ip_network(str(item["cidr"]).strip(), strict=False)
            expires = str(item.get("expires_at") or (now + timedelta(hours=ttl_hours)).isoformat())
            if expires <= now_iso:
                continue
            prepared[str(net)] = (str(net), source, str(item.get("threat_type") or "drop_netblock")[:64], expires)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM cidrs WHERE source = ?", (source,))
                if prepared:
                    conn.executemany(
                        "INSERT INTO cidrs(cidr, source, threat_type, expires_at) VALUES (?, ?, ?, ?)",
                        list(prepared.values()),
                    )
                conn.execute(
                    "INSERT INTO feed_state(feed, status, last_synced, record_count, ttl_hours, detail, url) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(feed) DO UPDATE SET status=excluded.status, last_synced=excluded.last_synced, "
                    "record_count=excluded.record_count, ttl_hours=excluded.ttl_hours, detail=excluded.detail, url=excluded.url",
                    (source, status, now_iso, len(prepared), float(ttl_hours), detail[:240], url[:300]),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._cache_sig = None
        return len(prepared)

    def replace_kev(
        self,
        vulns: list[dict],
        *,
        ttl_hours: float = 168.0,
        status: str = "ok",
        detail: str = "",
        url: str = "",
    ) -> int:
        now = _utc_now()
        now_iso = now.isoformat()
        expires = (now + timedelta(hours=ttl_hours)).isoformat()
        rows = {}
        for v in vulns:
            cve = str(v.get("cveID") or v.get("cve_id") or "").strip().upper()
            if not cve.startswith("CVE-"):
                continue
            rows[cve] = (
                cve,
                str(v.get("vendorProject") or v.get("vendor") or "")[:120],
                str(v.get("product") or "")[:120],
                str(v.get("vulnerabilityName") or v.get("vulnerability_name") or "")[:200],
                str(v.get("dateAdded") or v.get("date_added") or "")[:20],
                str(v.get("dueDate") or v.get("due_date") or "")[:20],
                str(v.get("knownRansomwareCampaignUse") or v.get("ransomware_use") or "Unknown")[:40],
                expires,
            )
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM kev")
                if rows:
                    conn.executemany(
                        "INSERT INTO kev(cve_id, vendor, product, vulnerability_name, date_added, due_date, ransomware_use, expires_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        list(rows.values()),
                    )
                conn.execute(
                    "INSERT INTO feed_state(feed, status, last_synced, record_count, ttl_hours, detail, url) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(feed) DO UPDATE SET status=excluded.status, last_synced=excluded.last_synced, "
                    "record_count=excluded.record_count, ttl_hours=excluded.ttl_hours, detail=excluded.detail, url=excluded.url",
                    ("CISA KEV", status, now_iso, len(rows), float(ttl_hours), detail[:240], url[:300]),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._cache_sig = None
        return len(rows)

    def record_feed_status(self, feed: str, status: str, detail: str = "", *, url: str = "", ttl_hours: float = 24.0) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT INTO feed_state(feed, status, last_synced, record_count, ttl_hours, detail, url) "
                    "VALUES (?, ?, ?, 0, ?, ?, ?) "
                    "ON CONFLICT(feed) DO UPDATE SET status=excluded.status, detail=excluded.detail, url=excluded.url",
                    (feed, status, None, float(ttl_hours), detail[:240], url[:300]),
                )
            finally:
                conn.close()

    def lookup(self, *, url: str = "", domain: str = "", ip: str | None = None, file_hash: str | None = None) -> dict:
        with self._lock:
            self._ensure_cache()
            bloom = self._bloom
            cidrs = self._cidrs
        now_iso = _utc_now().isoformat()
        candidates = []
        if url:
            candidates.append(("url", url.strip()))
        if domain:
            candidates.append(("domain", domain.strip().lower().rstrip(".")))
        if ip:
            try:
                candidates.append(("ip", str(ipaddress.ip_address(ip))))
            except ValueError:
                pass
        if file_hash:
            candidates.append(("hash", file_hash.strip().lower()))

        probable = [(k, v) for k, v in candidates if bloom.might_contain(f"{k}:{v}")]
        hits = []
        if probable:
            conn = self._connect()
            try:
                for kind, value in probable:
                    for row in conn.execute(
                        "SELECT kind, value, source, threat_type, confidence, expires_at FROM iocs "
                        "WHERE kind = ? AND value = ? AND expires_at > ?",
                        (kind, value, now_iso),
                    ):
                        hits.append({
                            "scope": row["kind"],
                            "value": row["value"],
                            "source": row["source"],
                            "threat_type": row["threat_type"],
                            "confidence": row["confidence"],
                            "expires_at": row["expires_at"],
                        })
            finally:
                conn.close()

        cidr_hits = []
        if ip and cidrs:
            try:
                parsed_ip = ipaddress.ip_address(ip)
                for net, src, threat, exp in cidrs:
                    if parsed_ip.version == net.version and parsed_ip in net:
                        cidr_hits.append({"cidr": str(net), "source": src, "threat_type": threat, "expires_at": exp})
            except ValueError:
                pass

        matched = bool(hits or cidr_hits)
        return {
            "status": "Match" if matched else "No match",
            "hits": hits,
            "cidr_hits": cidr_hits,
            "checked_via": "bloom+sqlite" if probable else "bloom-fast-miss",
        }

    def kev_search(self, query: str, limit: int = 15) -> list[dict]:
        term = f"%{query.strip()}%"
        if len(query.strip()) < 2:
            return []
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT cve_id, vendor, product, vulnerability_name, date_added, due_date, ransomware_use "
                "FROM kev WHERE cve_id LIKE ? OR vendor LIKE ? OR product LIKE ? OR vulnerability_name LIKE ? "
                "ORDER BY date_added DESC LIMIT ?",
                (term, term, term, term, max(1, min(limit, 50))),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def telemetry(self) -> dict:
        with self._lock:
            self._ensure_cache()
            bloom_count = self._bloom.count
        now_iso = _utc_now().isoformat()
        conn = self._connect()
        try:
            total_iocs = conn.execute("SELECT COUNT(*) FROM iocs WHERE expires_at > ?", (now_iso,)).fetchone()[0]
            total_cidrs = conn.execute("SELECT COUNT(*) FROM cidrs WHERE expires_at > ?", (now_iso,)).fetchone()[0]
            total_kev = conn.execute("SELECT COUNT(*) FROM kev WHERE expires_at > ?", (now_iso,)).fetchone()[0]
            feeds = [dict(row) for row in conn.execute("SELECT * FROM feed_state ORDER BY feed")]
            last_synced = max((f["last_synced"] for f in feeds if f["last_synced"]), default=None)
        finally:
            conn.close()
        return {
            "db_path": str(self.db_path),
            "last_synced": last_synced,
            "total_iocs": total_iocs,
            "total_cidrs": total_cidrs,
            "total_kev": total_kev,
            "bloom_size": bloom_count,
            "feeds": feeds,
        }
