<div align="center">

<img src="static/favicon.svg" alt="PhishMatrix logo" width="84" height="84" />

# PhishMatrix v8.1

### Enterprise-Grade, Zero-Key-Ready Phishing Triage & Threat Intelligence Command Center

**A passive, multi-modal SOC investigation workbench that fuses a local SQLite + Bloom IOC index (`47,200+` live indicators), a `635,521`-URL historical index, ML scoring, keyless DoH/RDAP/ASN telemetry, and VirusTotal/URLScan/AbuseIPDB/OTX/GreyNoise/URLhaus/ThreatFox/Shodan APIs — with deterministic, MITRE-mapped explainability.**

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Heroku%20App-1677FF?style=for-the-badge&logo=heroku&logoColor=white)](https://phish-matrix-ayush-201b6a00382e.herokuapp.com/)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-v0.136-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Tests](https://img.shields.io/badge/Tests-224%20Pytest%20%7C%208%20JS%20PASS-10B981?style=for-the-badge&logo=pytest&logoColor=white)](.github/workflows/ci.yml)
[![Rules](https://img.shields.io/badge/Detection%20Rules-91%20Rules-F59E0B?style=for-the-badge)](app/scoring.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-64748B?style=for-the-badge)](LICENSE)

[**Live App**](https://phish-matrix-ayush-201b6a00382e.herokuapp.com/) · [**Health Endpoint**](https://phish-matrix-ayush-201b6a00382e.herokuapp.com/health) · [**Architecture**](#architecture) · [**Why It Stands Out**](#why-phishmatrix-stands-out) · [**Quick Start**](#quick-start)

</div>

---

## Live Dashboard Preview

### Real-Time Malicious Detection (`br-icloud.com.br` → `MALICIOUS 100/100 · HIGH conf`)
Live scan fusing **VirusTotal v3 (`12/93` engines)**, **Kaggle historical phishing match**, **DoH DNS/SPF/DMARC**, **RIPEstat ASN (`AS133618`)**, and **RDAP domain age (`1079 days`)** — complete with crimson posture bar, floating alert toast, and interactive VT breakdown bar.

![PhishMatrix live malicious phishing detection on br-icloud.com.br](docs/screenshots/malicious-detection.png)

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/command-center.png" alt="Balanced 3-column Threat Command Center UI" />
      <br /><sub><b>Obsidian 3-Column Command Deck</b> — Balanced triage console, 4-up Local IOC index, Live Signal Snapshot &amp; analog SOC World Clocks</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/ioc-sync-live.png" alt="Live 47,200 IOC sync telemetry on Heroku" />
      <br /><sub><b>Live 47,200+ IOC Sync on Heroku</b> — Background <code>202 Accepted</code> sync across ThreatFox (45,131), CISA KEV (1,867), Spamhaus DROP (1,767), OpenPhish (297) &amp; Feodo (5)</sub>
    </td>
  </tr>
</table>

---

## Why PhishMatrix Stands Out

Most portfolio phishing detectors wrap a single regex or one VirusTotal endpoint behind a basic form. **PhishMatrix v8.1** was architected like a real production SOC triage platform:

| Dimension | Typical Phishing Tool | **PhishMatrix v8.1** |
| :--- | :--- | :--- |
| **API Dependency** | Breaks without paid API keys | **Zero-key-ready** (SQLite + Bloom IOCs, DoH, RDAP, RIPEstat, heuristics, ML) + seamlessly enriches with **10+ live APIs** when keys exist |
| **Scoring Transparency** | Black-box `%` or unbounded points | **Deterministic, family-capped scoring** (`schema v2.0`), explicit rule IDs, **MITRE ATT&amp;CK** mapping, confidence levels &amp; provenance |
| **Verdict Honesty** | Labels everything unflagged as "Safe" | Strictly separates `TRUSTED_ROOT`, `CLEAN`, `LOW_SIGNAL`, `INCONCLUSIVE` (**never shown as `SAFE`**), `SUSPICIOUS`, and `MALICIOUS` |
| **Attack Coverage** | URL strings only | **6 full modes:** URL/Domain/IP, `.EML` forensics, inert HTML DOM/JS lures, Hash + **file magic-byte spoofing**, Bulk (8x), 4-tier WHOIS/RDAP |
| **Security Posture** | Uses `innerHTML` or fetches untrusted pages | **Passive-by-default:** never executes HTML/files, SSRF protection, strict CSP (`connect-src 'self'`), honeypot traps, rate limiting, zero secrets in git |
| **Resilience &amp; Scale** | Slow sequential calls &amp; router timeouts | Async `asyncio.gather` with **independent bounded timeouts**, background **`202 Accepted` feed sync** (zero Heroku `503`), **Shodan `403` → InternetDB auto-fallback** |
| **SOC Outputs** | Plain screen text | **Case JSON**, **Email PDF** (ReportLab), **SIEM event**, downloadable **`Sigma / YARA` pack (`.zip`)**, `/health` &amp; `/metrics` (JSON + Prometheus) |
| **Deployment Flexibility** | Locked to one PaaS | **Zero-Vercel Hybrid:** Heroku + GitHub Auto-Deploy, GitHub Codespaces, local Python, **plus** pure-JS GitHub Pages mirror (`engine.js`) |

---

## Architecture

```mermaid
flowchart LR
    U["SOC Analyst / Browser"] --> UI["Command Center UI (Obsidian Glass, Strict CSP)"]
    UI --> API["FastAPI Backend + Security Middleware (Rate Limit, WAF, Honeypot)"]
    API --> LOCAL["Local Engine: 91 Rules, 50 Brands, IDN/Confusables, ML Model"]
    API --> IOC["SQLite WAL + Bloom Filter (IOCs, CIDRs, CISA KEV)"]
    API --> HIST["635,521-URL Kaggle Historical Binary Index"]
    API --> KEYLESS["Keyless Intel: DoH DNS/SPF/DMARC, RIPEstat ASN, 4-Tier RDAP/WHOIS, crt.sh"]
    API --> KEYED["Optional Live APIs: VT v3, URLScan, AbuseIPDB, OTX, GreyNoise, URLhaus, ThreatFox, Shodan"]
    LOCAL & IOC & HIST & KEYLESS & KEYED --> SCORE["Deterministic Family-Capped Scorer (schema v2.0)"]
    SCORE --> OUT["Verdict, Confidence, MITRE Map, JSON/PDF/SIEM, Sigma/YARA Pack"]
```

---

## Core Capabilities

### 1. Six Passive Investigation Modes
- **`URL / IP` Triage** — RFC-3492 Punycode/IDN decoding, Unicode 18.0 confusables/homoglyphs, **50 global & Indian brand** checks (14 conservative for email), shorteners, dynamic DNS, `@`-authority obfuscation, embedded redirect lures, Shannon entropy, PSL `eTLD+1`, and a `393,134`-row logistic regression URL ML model (`ML_HIGH_RISK_URL` calibrated at `>= 0.90`, excluding bare IPs & trusted roots).
- **`Email / .EML` Forensics** — Raw paste or `.eml` upload (up to 50 KB) analyzing `Received:` hop-chain delays/skew, `From` / `Reply-To` / `Return-Path` / `Message-ID` alignment (SPF/DKIM/DMARC), BEC/urgency language, attachment MIME vs magic-bytes mismatch, optional live link enrichment (up to 3 URLs), and **PDF report generation**.
- **`HTML` Sample Analyzer** — Inert static DOM inspection (zero script execution) detecting cross-origin credential forms, webhook exfiltration, hidden DOM lures (`display:none`, `opacity:0`, zero-font), `data:`/`base64` HTML payloads, ClickFix clipboard hijacks, and obfuscated JS indicators.
- **`Hash` &amp; Local Artifact Inspector** — MD5/SHA-1/SHA-256 normalization + local SQLite/Bloom IOC lookup + optional VirusTotal/MalShare check; local file inspection (up to 1 MiB) catches **magic-byte spoofing** (e.g., an executable disguised as `.pdf`).
- **`Bulk` Scan** — Parallel assessment of up to 8 indicators with structured summary table.
- **`WHOIS / RDAP` Dossier** — 4-tier lookup chain: Authoritative RDAP → HTTPS WHOIS API (WhoisXML / IP2WHOIS / APILayer) → safe single-hop `rdap.org` → 28-TLD Port-43 WHOIS (age, registrar, IANA ID, DNSSEC, nameservers, `clientHold`/`serverHold`, short-lifespan flags).

### 2. Multi-Layer Threat Intelligence Fusion
| Layer | Sources | Key Required? |
| :--- | :--- | :---: |
| **Local SQLite + Bloom Index** | ThreatFox (`45,131`), CISA KEV (`1,867`), Spamhaus DROP (`1,767` CIDRs), OpenPhish (`297`), Feodo Tracker (`5`) | Free Auth-Key for ThreatFox/URLhaus |
| **Historical Archive &amp; ML** | `635,521`-URL Kaggle binary prefix index + local URL ML model (`url_model.json`) | No |
| **Keyless Network Intel** | DNS-over-HTTPS (`A`, `AAAA`, `MX`, `TXT` SPF/DMARC, `NS` + Google DoH fallback &amp; Null-MX filtering), RIPEstat ASN/BGP, RDAP/WHOIS, `crt.sh` CT | No |
| **Live Reputation APIs** | VirusTotal v3 (`93` engines, exact URL + domain/IP/hash), URLScan (+ recent malicious scans), AbuseIPDB, AlienVault OTX, GreyNoise, URLhaus (host + exact URL), ThreatFox, Shodan → auto-fallback to **Shodan InternetDB** | Free API keys via env vars |
| **Optional Extensions** | Google Web Risk, Pulsedive, MalShare, Mailboxlayer, Project Honey Pot, IP-API Pro, AI summaries (Groq / Gemini / OpenRouter) | Optional |

### 3. Production Engineering &amp; Observability Highlights
- **Atomic IOC Engine (`app/ioc_store.py` + `sync_feeds.py`):** SQLite WAL + 32 KiB pure-Python Bloom filter + CIDR prefix matching + TTL expiry + `BEGIN IMMEDIATE` / `ROLLBACK` atomic replacement + background **`202 Accepted`** sync runner with live UI polling.
- **Fault Isolation:** Independent bounded timeouts per keyless lookup so an intermittent upstream `502` (e.g., `crt.sh`) never degrades DoH, ASN, or RDAP results.
- **Strict Security Controls (`app/middleware.py`):** CSP `connect-src 'self'`, no `innerHTML` with untrusted inputs, SSRF &amp; non-public IP blocking, UTF-8-safe `hmac.compare_digest` bearer-token auth for cross-origin API access, configurable CORS allowlist, rate limiting, and honeypot decoy endpoints (`/admin`, `/.env`, `/wp-admin`, `/phpmyadmin`).
- **Automated Quality Gate (`.github/workflows/ci.yml`):** **`224` passing pytest tests** + **`8/8` pure-JS browser engine tests** + GitHub Pages build smoke check on every push.
- **Ops Endpoints:** `/health` · `/metrics` · `/metrics?format=prom` · `/api/v1/ioc/status` · `/api/v1/ioc/sync` · `/api/v1/kev?q=` · `/api/v1/capabilities` · `/api/v1/rules` · `/api/v1/rules/pack.zip`.

---

## Quick Start

### Option A — Run Locally (Windows / Linux / macOS)
```bash
git clone https://github.com/ayushkp930/Phish-matrix.git
cd Phish-matrix
python -m venv .venv
# Windows: .\.venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -r requirements-test.txt
cp .env.example .env

# Populate local SQLite + Bloom IOC index (zero-key feeds work immediately)
python sync_feeds.py --all

# Launch console at http://127.0.0.1:8000/
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Option B — Deploy on Heroku (GitHub Auto-Deploy)
1. Fork or connect **`ayushkp930/Phish-matrix`** (`main`) in **Heroku Dashboard → Deploy → GitHub** (`Procfile` &amp; `.python-version` `3.11` are pre-configured).
2. Add Config Vars under **Settings → Config Vars**:
   - `PHISHMATRIX_DNS_LOOKUPS=1`
   - `PHISHMATRIX_PUBLIC_INTEL=1`
   - *(Optional live APIs — add anytime, Heroku auto-restarts):* `VT_API_KEY` + `PHISHMATRIX_VT_SHARE=1`, `ABUSECH_AUTH_KEY` + `PHISHMATRIX_URLHAUS_PATH_SHARE=1`, `URLSCAN_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `GREYNOISE_API_KEY`, `SHODAN_API_KEY`.
3. Click **Sync Free Feeds** in the dashboard (or schedule `python sync_feeds.py --all` daily via **Heroku Scheduler**, since Heroku dynos use an ephemeral filesystem).

### Option C — Run Tests
```bash
pytest -q
node tests/test_engine_js.mjs
python scripts/build_pages.py
```

---

## Project Structure

```text
Phish-matrix/
├── app/
│   ├── main.py                  # FastAPI routes, background 202 IOC sync, health & metrics
│   ├── config.py                # Validated settings, JSON logging, runtime metrics
│   ├── ioc_store.py             # SQLite WAL + pure-Python Bloom filter + CIDR + CISA KEV
│   ├── orchestrator.py          # Async multi-layer scan pipeline & verdict synthesis
│   ├── scoring.py               # 74 core rules, family caps, schema v2.0, MITRE ATT&CK
│   ├── email_parser.py          # Hop-chain, alignment matrix, BEC & magic-bytes checks
│   ├── dataset_model.py         # Logistic regression URL scorer (url_model.json)
│   ├── historical_intel.py      # 635,521-URL Kaggle binary prefix index lookup
│   ├── middleware.py            # CSP, CORS allowlist, bearer auth, rate limit, WAF
│   └── engines/
│       ├── threat_intel.py      # VirusTotal v3, AbuseIPDB, ThreatFox, URLhaus
│       ├── legacy_intel.py      # URLScan, OTX, GreyNoise, Shodan -> InternetDB fallback
│       ├── keyless_intel.py     # DoH (SPF/DMARC), crt.sh CT, RIPEstat ASN/BGP
│       ├── forensics.py         # 4-tier WHOIS / RDAP & EPP hold/lifespan analysis
│       ├── heuristics.py        # 50+ URL brands, confusables, entropy, redirects
│       ├── dom_hunter.py        # Inert HTML lure, hidden DOM & obfuscated JS hunter
│       ├── artifacts.py         # Magic-byte verification & hash normalization
│       ├── rule_pack.py         # Downloadable Sigma / YARA rule pack generator
│       └── soc_generator.py     # Case JSON & SIEM event schema v2.0 formatter
├── static/
│   ├── index.html               # Accessible Obsidian Command Center UI
│   ├── workbench.css            # Responsive glassmorphic SOC theme
│   ├── workbench.js             # Live + static client controller (zero innerHTML)
│   ├── engine.js                # Pure-JS browser engine for GitHub Pages mode
│   └── favicon.svg              # Custom hexagonal matrix-node PM brand mark
├── sync_feeds.py                # Atomic CLI & background feed sync engine
├── scripts/build_pages.py       # Static GitHub Pages bundler (_site/)
├── Procfile & .python-version   # Ready for Heroku deployment (Python 3.11)
└── docs/screenshots/            # Verified live dashboard screenshots
```

---

## Security &amp; Honest Limitations

- **Zero hardcoded secrets:** `.env`, `ioc_index.db*`, `intel-snapshot.json`, and `_site/` are strictly `.gitignore`d. Never commit API keys or paste them into client-side JavaScript.
- **Accuracy transparency:** No passive phishing scanner can honestly guarantee literally 100% zero-miss detection against brand-new unseen zero-day infrastructure. PhishMatrix mitigates blind spots by combining **91 explainable rules**, **47,200+ synced IOCs/CIDRs**, **635k historical URLs**, **live multi-vendor APIs**, and **honest `INCONCLUSIVE` verdicts** when live coverage is insufficient.
- **Upstream note:** `abuse.ch` anonymous CSV exports require a free `Auth-Key` (`auth.abuse.ch`), SSLBL is retired upstream, Shodan `/host` requires a paid tier (gracefully falling back to keyless **Shodan InternetDB**), and `crt.sh` occasionally returns transient `502` responses without affecting DoH/ASN/RDAP.

---

<div align="center">

Built by [**Ayush Kumar Patel**](https://github.com/ayushkp930) · Released under the [MIT License](LICENSE)

*If you find this project useful or want to discuss cybersecurity engineering, feel free to star the repo or connect on GitHub.*

</div>
