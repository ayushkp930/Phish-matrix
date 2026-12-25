"""Validated runtime configuration, structured JSON logging, and lightweight metrics."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

SCHEMA_VERSION = "2.0"


@dataclass(frozen=True)
class Settings:
    offline: bool
    ioc_db_path: Path
    feed_timeout_s: float
    rate_limit_per_min: int
    doh_url: str
    keyless_intel_enabled: bool
    schema_version: str = SCHEMA_VERSION


def _parse_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as err:
        raise ValueError(f"{name} must be an integer.") from err
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}.")
    return value


def _parse_float(name: str, default: float, *, minimum: float, maximum: float) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as err:
        raise ValueError(f"{name} must be a number.") from err
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}.")
    return value


def load_settings() -> Settings:
    doh_url = os.getenv("PHISHMATRIX_DOH_URL", "https://cloudflare-dns.com/dns-query").strip()
    if not doh_url.startswith("https://"):
        raise ValueError("PHISHMATRIX_DOH_URL must use HTTPS.")
    db_raw = os.getenv("PHISHMATRIX_IOC_DB", "ioc_index.db").strip() or "ioc_index.db"
    return Settings(
        offline=os.getenv("PHISHMATRIX_OFFLINE", "0") == "1",
        ioc_db_path=Path(db_raw),
        feed_timeout_s=_parse_float("PHISHMATRIX_FEED_TIMEOUT", 15.0, minimum=1.0, maximum=120.0),
        rate_limit_per_min=_parse_int("PHISHMATRIX_RATE_LIMIT", 30, minimum=1, maximum=600),
        doh_url=doh_url,
        keyless_intel_enabled=os.getenv("PHISHMATRIX_KEYLESS_INTEL", "1") != "0",
        schema_version=SCHEMA_VERSION,
    )


class _JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": self.formatTime(record, datefmt="%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        return json.dumps(payload, ensure_ascii=True)


def configure_logging() -> None:
    root = logging.getLogger("phishmatrix")
    if root.handlers:
        return
    handler = logging.StreamHandler()
    handler.setFormatter(_JsonLogFormatter())
    root.addHandler(handler)
    root.setLevel(os.getenv("PHISHMATRIX_LOG_LEVEL", "INFO").upper())


class Metrics:
    """Thread-safe in-memory runtime counters and latency summary."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started_at = time.time()
        self._scans_total = 0
        self._scans_by_mode: Counter[str] = Counter()
        self._scans_by_verdict: Counter[str] = Counter()
        self._latency_ms_sum = 0.0
        self._cache_hits = 0
        self._cache_misses = 0
        self._provider_errors: Counter[str] = Counter()

    def record_scan(self, mode: str, verdict: str, duration_ms: float) -> None:
        with self._lock:
            self._scans_total += 1
            self._scans_by_mode[mode] += 1
            self._scans_by_verdict[verdict] += 1
            self._latency_ms_sum += max(0.0, float(duration_ms))

    def record_cache(self, *, hit: bool) -> None:
        with self._lock:
            if hit:
                self._cache_hits += 1
            else:
                self._cache_misses += 1

    def record_provider_error(self, provider_name: str) -> None:
        with self._lock:
            self._provider_errors[provider_name] += 1

    def snapshot(self) -> dict:
        with self._lock:
            avg = round(self._latency_ms_sum / self._scans_total, 2) if self._scans_total else 0.0
            return {
                "uptime_seconds": round(max(0.0, time.time() - self._started_at), 1),
                "scans_total": self._scans_total,
                "scans_by_mode": dict(self._scans_by_mode),
                "scans_by_verdict": dict(self._scans_by_verdict),
                "avg_scan_latency_ms": avg,
                "cache_hits": self._cache_hits,
                "cache_misses": self._cache_misses,
                "provider_errors": dict(self._provider_errors),
            }

    def to_prometheus(self) -> str:
        snap = self.snapshot()
        lines = [
            "# HELP phishmatrix_scans_total Total triage scans completed",
            "# TYPE phishmatrix_scans_total counter",
            f"phishmatrix_scans_total {snap['scans_total']}",
            "# HELP phishmatrix_avg_scan_latency_ms Average scan latency in ms",
            "# TYPE phishmatrix_avg_scan_latency_ms gauge",
            f"phishmatrix_avg_scan_latency_ms {snap['avg_scan_latency_ms']}",
            "# HELP phishmatrix_cache_hits_total Cache hit count",
            "# TYPE phishmatrix_cache_hits_total counter",
            f"phishmatrix_cache_hits_total {snap['cache_hits']}",
            "# HELP phishmatrix_cache_misses_total Cache miss count",
            "# TYPE phishmatrix_cache_misses_total counter",
            f"phishmatrix_cache_misses_total {snap['cache_misses']}",
        ]
        for mode, count in sorted(snap["scans_by_mode"].items()):
            lines.append(f'phishmatrix_scans_by_mode_total{{mode="{mode}"}} {count}')
        for verdict, count in sorted(snap["scans_by_verdict"].items()):
            lines.append(f'phishmatrix_scans_by_verdict_total{{verdict="{verdict}"}} {count}')
        for prov, count in sorted(snap["provider_errors"].items()):
            lines.append(f'phishmatrix_provider_errors_total{{provider="{prov}"}} {count}')
        return "\n".join(lines) + "\n"


METRICS = Metrics()
