# PhishMatrix Hybrid Rebuild Design

Date: 2026-12-22  
Target repo: `https://github.com/ayushkp930/PhishMatrix` (baseline: v7.9.0, commit `d31c46a`)  
Target version: `8.0.0`

## Intent and Why

The user wants to rebuild **PhishMatrix** to detect phishing with high accuracy, with proper **VirusTotal** and **WHOIS lookup** API integrations, and **without Vercel** — running strictly through **GitHub** (GitHub Pages + GitHub-native tooling / local Python).

Two constraints discovered in the baseline repo drive this rebuild:
1. **Static UI regression:** `static/index.html` only exposes email paste / `.eml` upload after PR #13, while the backend still provides URL, HTML, hash, and bulk endpoints.
2. **Hosting constraint:** GitHub Pages serves only static HTML/CSS/JS. It cannot execute FastAPI (`app/main.py`), cannot protect secret API keys, and **VirusTotal API v3 does not send browser CORS headers**. Meanwhile, RFC-7480 compliant **RDAP** (`rdap.org` and registry endpoints) does send `Access-Control-Allow-Origin: *` and works directly in browsers.

## Goals, Non-Goals, and Anti-Goals

### Goals
- **GitHub-only hybrid operation (zero Vercel):**
  - **GitHub Pages static app** (auto-deployed via GitHub Actions) that works instantaneously in the browser with a pure JS port of the local detection rules, Unicode confusables, bundled `url_model.json`, email/EML parser, HTML DOM analyzer, bulk scanner, SOC rule templates, and **live browser RDAP WHOIS lookups**.
  - **Rebuilt Python FastAPI backend** runnable locally or via **one-click GitHub Codespaces** (`.devcontainer/devcontainer.json`), providing full server-side accuracy with secret API keys kept strictly in `.env` or Codespaces Secrets.
- **Upgraded VirusTotal v3 integration:**
  - Add exact **URL lookup** (`GET /api/v3/urls/{base64url_id}`) alongside domain and IP lookups, plus file hash lookups (`GET /api/v3/files/{hash}`).
  - Optional active URL submission (`PHISHMATRIX_VT_SUBMIT=1`, off by default) when an exact URL is unknown (`404`).
  - Dedicated `POST /api/v1/virustotal` endpoint and rich engine breakdown (malicious/suspicious/harmless/undetected counts, reputation, categories, last analysis timestamp, safe VT link).
- **Upgraded WHOIS & RDAP lookup engine:**
  - Multi-tier lookup: direct authoritative RDAP (`.com`, `.net`, `.in` + IANA bootstrap) → configured HTTPS WHOIS API (**WhoisXML**, **IP2WHOIS**, or **APILayer WHOIS**) → `https://rdap.org/domain/{root}` fallback → expanded port-43 socket WHOIS fallback across common TLDs (`.org`, `.info`, `.io`, `.co`, `.ai`, `.xyz`, `.app`, `.dev`, `.top`, `.buzz`, `.icu`, `.online`, `.site`, `.shop`, `.uk`, `.de`, `.me`, `.biz`, `.club`, `.vip`, `.live`, `.pro`, `.us`, `.ca`, `.au`).
  - Dedicated `POST /api/v1/whois` endpoint and full WHOIS/RDAP dossier UI showing registrar, IANA ID, created/updated/expiry dates, exact age, EPP status codes (e.g., `clientHold`/`serverHold`), nameservers, DNSSEC, registrant country/org (privacy-safe), abuse email, and lookup source.
- **Higher phishing detection accuracy (measurable, low false positives):**
  - Expanded global + Indian brand impersonation list and Unicode 18.0 confusables skeleton matching reused for URL domains (not only email).
  - Structural URL heuristics (IDN/punycode, brand-in-subdomain, typosquat/edit-distance, abused disposable TLDs, dynamic DNS hosts, URL shorteners, raw/ambiguous IP logins, high-risk payload extensions, suspicious redirect/userinfo patterns, domain entropy paired with lures).
  - WHOIS risk signals (`NRD_24H`, `NRD_30D`, `WHOIS_HOLD_STATUS`, `WHOIS_SHORT_LIFESPAN`).
  - Refined VirusTotal scoring tiers so exact-URL malicious matches drive high-confidence verdicts and weak 1–2 engine detections surface as `SUSPICIOUS` / `LOW_SIGNAL` rather than being dropped to 0.
  - Optional **live link enrichment inside Email scans** (toggleable; off by default in API so offline tests stay deterministic) extracting up to 5 non-allowlisted URLs from a message and running VT + WHOIS + URLScan + historical index against them.
  - Maintain **honest accuracy reporting** (never claiming impossible 100% zero-miss detection; validate with automated unit tests + `scripts/evaluate_rules.py` + `test_offline_precision.py`).
- **Full multi-mode dark SOC console (`static/`):** Restore URL/Domain/IP, Email/.EML, HTML Sample, File Hash, Bulk Scan (up to 8), and dedicated WHOIS Lookup tabs in a unified interface that auto-detects **Live Python API** vs **Static GitHub Pages** mode.

### Non-Goals
- Deploying to Vercel or any third-party PaaS backend.
- Active crawling, headless browser rendering, or HTTP fetching of untrusted phishing URLs (remains strictly passive by default so users' IPs/machines are not exposed to exploit kits or cloaking beacons).
- Training a giant runtime ML stack requiring `scikit-learn` / `torch` in production (keep lightweight JSON logistic model `app/url_model.json` + deterministic evidence rules).
- Storing scan history in a remote database or shipping multi-user auth.
- Guaranteeing 100% recall on unseen zero-day phishing links or paraphrased non-English BEC emails.

### Anti-Goals (Failure Conditions)
- Committing or hardcoding any API key (`VT_API_KEY`, WHOIS keys, etc.) in git, GitHub Pages output, or frontend JS.
- Sending unencrypted HTTP requests, disabling SSRF / non-public IP checks, following arbitrary redirects from upstream APIs, or executing untrusted HTML/scripts in either Python or browser JS.
- Breaking existing precision benchmarks (benign fixtures suddenly flagged as `SUSPICIOUS`/`MALICIOUS`).
- Shipping a broken GitHub Pages deploy where clicking Analyze on URL/Email/HTML shows a 404/network error against `/api/v1/...`.

## Constraints
- **Python runtime:** Python 3.11+ with existing core dependencies (`fastapi`, `uvicorn`, `httpx[socks]`, `pydantic`, `idna`, `python-dotenv`, `beautifulsoup4`, `tldextract`, `dnspython`, `reportlab`). No heavy new runtime dependencies.
- **GitHub Pages output:** Must be pure static assets (`index.html`, CSS, JS, JSON data files `url_model.json` and `confusables-18.json`) built cleanly into `_site/` via a small build script (`scripts/build_pages.py`) and deployed by `.github/workflows/pages.yml`.
- **Browser security:** Static JS HTML analyzer uses `DOMParser` (inert, no script execution, no image/link fetches). All rendered IOCs are escaped via `textContent` / safe DOM builders and defanged in exports.
- **Backend privacy/safety:** Keep `app/security.py` SSRF checks, bounded response reading (`provider_http.py` 512 KB cap, 4s timeout, HTTPS-only, `follow_redirects=False`), `printable()` sanitization, and query redaction for exported URLs.
- **Environment variables:** Keep every existing env var name intact (`VT_API_KEY`, `WEBRISK_API_KEY`, `URLSCAN_API_KEY`, `ABUSEIPDB_API_KEY`, `ABUSECH_AUTH_KEY`, `OTX_API_KEY`, `PULSEDIVE_API_KEY`, `GREYNOISE_API_KEY`, `SHODAN_API_KEY`, `MALSHARE_API_KEY`, `MAILBOXLAYER_API_KEY`, `HTTPBL_API_KEY`, `IP_API_KEY`, `GROQ_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, `PHISHMATRIX_*`). Add only:
  - `WHOISXML_API_KEY`
  - `IP2WHOIS_API_KEY`
  - `APILAYER_WHOIS_API_KEY`
  - `PHISHMATRIX_VT_URL_QUERY_SHARE` (default `0`, opt-in to include URL query strings in VirusTotal URL lookups/submissions)
  - `PHISHMATRIX_VT_SUBMIT` (default `0`, active URL submission opt-in)
  - `PHISHMATRIX_CORS_ORIGINS` (default empty; comma-separated origins allowed to call scan POSTs cross-origin)
  - `PHISHMATRIX_API_TOKEN` (default empty; optional shared bearer token required for cross-origin POSTs when set, preventing quota drain on public Codespaces ports)
- **Repository location (local workspace):** Work inside `C:\Users\ayush\.gemini\antigravity\scratch\PhishMatrix` (copied/cloned cleanly from the GitHub repo) and verify `git` status without auto-pushing unless the user asks.

## Approaches Considered

1. **Pure GitHub Pages (static JS + live RDAP WHOIS only)**
   - *Pros:* Zero server, instant link, works forever on GitHub Pages.
   - *Cons:* Cannot call VirusTotal API v3 directly (CORS blocked + API key leak risk), cannot keep secret WHOIS API keys, loses 635k Kaggle binary index & 15+ OSINT feeds.
   - *Why rejected:* Misses the user's core requirement for real VirusTotal + full-accuracy phishing detection.

2. **GitHub Pages UI + GitHub Actions backend (`workflow_dispatch`)**
   - *Pros:* 100% GitHub-hosted, secret keys stay in GitHub Repository Secrets, runs full Python backend.
   - *Cons:* Every live scan takes ~20–60s async queue time, poor interactive UX, and public repos risk exposing submitted URLs/artifacts in Actions logs.
   - *Why rejected:* Slow UX and privacy leak hazard on a public repo.

3. **Hybrid: GitHub Pages (instant JS engine + live RDAP) + Rebuilt Python FastAPI Engine (Local / GitHub Codespaces)** *(Selected by user)*
   - *Pros:* Instant working GitHub Pages deployment with no Vercel; full multi-mode console in both environments; secret VirusTotal + HTTPS WHOIS APIs + all 15+ OSINT feeds + 635k historical index work safely via local Python or one-click GitHub Codespaces; browser can also connect to a custom Codespaces/localhost backend URL saved in `localStorage`.
   - *Cons:* Users visiting only the public GitHub Pages URL without starting Codespaces/local Python get client-side analysis + live RDAP WHOIS, not server-side VirusTotal. The UI makes this distinction explicit.

## Architecture & Component Design

### 1. VirusTotal v3 Engine (`app/engines/threat_intel.py`, `app/scoring.py`)
- **Privacy & opt-in contract (settled as best practice: Option 1A):**
  - `PHISHMATRIX_VT_SHARE` stays opt-in (`0`) by default so sensitive/internal indicators are never transmitted accidentally. Users enable it with `PHISHMATRIX_VT_SHARE=1` in `.env` or Codespaces Secrets.
  - Under `PHISHMATRIX_VT_SHARE=1`, domain, IP, and file hash lookups run normally. For exact **URL** lookups (`GET /api/v3/urls/{url_id}`), query strings are **stripped by default** (`scheme://host[:port]/path`) so private tokens never leave the machine. Setting `PHISHMATRIX_VT_URL_QUERY_SHARE=1` explicitly opts in to sending the full query-bearing URL (still excluding client-side fragments).
  - **Optional active URL submit:** only if `PHISHMATRIX_VT_SUBMIT=1` (and `PHISHMATRIX_VT_SHARE=1`) and URL lookup returns `404` — submitting the query-free URL unless `PHISHMATRIX_VT_URL_QUERY_SHARE=1` — call `POST /api/v3/urls` and poll `GET /api/v3/analyses/{id}` up to 2 short retries within the scan budget (return `"Submitted · pending"` if still queued).
  - **Existing test compatibility:** `test_passive_provider_requests_carry_no_submitted_path_or_query` will be explicitly updated to verify the new default boundary (no query string transmitted when `PHISHMATRIX_VT_URL_QUERY_SHARE=0`, and path-only URL lookups gated cleanly under `PHISHMATRIX_VT_SHARE=1`).
  - **Domain, IP & File Hash lookups:** keep `GET /api/v3/domains/{domain}` and `GET /api/v3/ip_addresses/{ip}` (concurrent with URL lookup when scanning a full URL). Add `GET /api/v3/files/{hash}` to `POST /api/v1/hash-lookup` alongside MalShare (also gated by `PHISHMATRIX_VT_SHARE=1`).
- **Extracted metadata (safe subset):** `malicious`, `suspicious`, `harmless`, `undetected`, `total_engines`, `reputation`, `categories` (top 5 strings), `last_analysis_date` (ISO UTC), `permalink` (constructed strictly as `https://www.virustotal.com/gui/{url|domain|ip-address|file}/{id}`).
- **Scoring rules:**
  - Exact URL `malicious >= 2` → `TI_URL_EXACT` (`75` pts, `MALICIOUS`).
  - Exact URL `malicious == 1` or `suspicious >= 2` → `TI_VT_URL_WEAK` (`30` pts, `url_reputation` family, reaches `SUSPICIOUS`).
  - Exact URL `malicious == 0` and `suspicious == 1` → status `"Weak signal"` (`0` pts, does **not** clear to `CLEAN`, leaves verdict `INCONCLUSIVE` unless other findings raise it).
  - Domain `malicious >= 3` → `TI_DOMAIN` (`35` pts).
  - Domain `malicious` in `{1, 2}` or `suspicious >= 2` → `TI_VT_DOMAIN_WEAK` (`15` pts, `domain_reputation` family).
  - IP `malicious >= 3` → `TI_IP` (`12` pts).
  - File hash `malicious >= 2` → `TI_HASH_LISTED` (`35` pts), `malicious >= 5` → `TI_HASH_VT_CONFIRMED` (`70` pts, reaches `MALICIOUS`).
- **Coverage & freshness:** `virustotal_url` counts as a valid negative URL reputation source (`CLEAN`) in `reputation_coverage()` **only** when: `malicious == 0`, `suspicious == 0`, `total_engines > 0`, the URL has no fragment, **and** `last_analysis_date` is within the last **30 days** (older `0/0` caches report `"Stale no match"` and remain `INCONCLUSIVE`). When `PHISHMATRIX_VT_URL_QUERY_SHARE=0` and the submitted URL has a query string, coverage notes the query was excluded (does not falsely clear a query-keyed phishing URL as `CLEAN`).
- **Standalone endpoint:** `POST /api/v1/virustotal` accepting `{"indicator": "...", "type": "auto"|"url"|"domain"|"ip"|"hash"}` returning normalized VT results (validating input via `normalize_target()` / hash regex and checking `VT_API_KEY` + `PHISHMATRIX_VT_SHARE`).

### 2. WHOIS & RDAP Engine (`app/engines/forensics.py`, `app/scoring.py`)
- **Normalized dossier schema** (backward-compatible with existing `forensics.whois` fields):
  - Existing: `queried_domain`, `registrar`, `creation_date`, `expiry_date`, `registration_timestamp`, `registration_source`, `registration_status`, `domain_age_days`, `is_registered_within_24h`, `is_newly_registered`, `abuse_contact`, `nameservers` (cap raised from 4 to 8).
  - New: `updated_date`, `registrar_iana_id`, `status` (list of EPP status tokens, max 10), `dnssec`, `registrant_org`, `registrant_country`, `registration_lifespan_days`, `lookup_chain` (records which tiers were attempted and outcome status).
- **Lookup chain** (stops at first confirmed result with a valid creation date, merging missing metadata cleanly):
  1. Direct authoritative RDAP (`BUILTIN_RDAP` for `.com`, `.net`, `.in`, plus IANA bootstrap `data.iana.org/rdap/dns.json`).
  2. Configured HTTPS WHOIS API (first key set, respecting `provider_http.py` bounds):
     - `WHOISXML_API_KEY` → `GET https://www.whoisxmlapi.com/whoisserver/WhoisService?apiKey=...&domainName={root}&outputFormat=JSON` (note: credentials in query params — logging stays suppressed at `WARNING` for `httpx`/`httpcore` and errors never include URLs!).
     - `IP2WHOIS_API_KEY` → `GET https://api.ip2whois.com/v2?key=...&domain={root}`.
     - `APILAYER_WHOIS_API_KEY` → `GET https://api.apilayer.com/whois/query?domain={root}` with header `apikey`.
  3. Universal RDAP redirect/aggregator: `GET https://rdap.org/domain/{root}` (note: `rdap.org` returns `302` to the authoritative registry; manually follow **at most one** hop only after verifying the redirect target passes `trusted_registry_base()` — HTTPS, public domain, no IP literal, no private suffix, preserving SSRF protection!).
  4. Expanded port-43 socket WHOIS fallback covering 25+ TLDs (`.com`, `.net`, `.in`, `.org`, `.info`, `.io`, `.co`, `.ai`, `.xyz`, `.app`, `.dev`, `.top`, `.buzz`, `.icu`, `.online`, `.site`, `.shop`, `.uk`, `.de`, `.me`, `.biz`, `.club`, `.vip`, `.live`, `.pro`, `.us`, `.ca`, `.au`).
- **WHOIS scoring rules:**
  - `NRD_24H` (`40` pts, existing)
  - `NRD_30D` (`35` pts, existing)
  - `WHOIS_HOLD_STATUS` (`25` pts, `registration` family — `clientHold` or `serverHold` present in EPP status; cap `registration` at `50` so NRD + hold stacks moderately without hitting `MALICIOUS` alone!)
  - `WHOIS_SHORT_LIFESPAN` (`10` pts, `registration` family — confirmed `is_newly_registered` AND `registration_lifespan_days <= 370`, disposable 1-year burn domain signal).
- **Standalone endpoint:** `POST /api/v1/whois` accepting `{"target": "..."}` (domain, URL, or IP — extracts registrable root for URLs/domains; returns `not_applicable` with clear message for bare IPs).

### 3. Phishing Detection Accuracy Upgrades (`app/engines/heuristics.py`, `app/scoring.py`, `app/orchestrator.py`, `app/email_parser.py`)
- **Shared confusables & split brand catalogues:**
  - Extract a lightweight loader over bundled `app/confusables-18.json` (already used by email!) so URL domain analysis detects full Unicode homographs, not just the 11-char map in `heuristics.py`.
  - Split brand lists to avoid email false positives: keep `BRANDS` (existing 14 well-tested brands) conservative for `app/email_identity.py` so `test_email_forensics.py` stays clean, and add `URL_BRANDS` (~45 high-targeted global + Indian brands covering banking, payments, cloud/auth, social, crypto, courier, e-gov) for URL lexical/lookalike checks where DNS label boundaries and lure pairing keep FPR low.
- **Precision-preserving new URL rules** (all verified against existing `test_offline_precision.py` benign suite):
  - `URL_SHORTENER` (`8` pts, context/suspicious indirection): known URL shortener domains (`bit.ly`, `tinyurl.com`, `t.co`, `is.gd`, `cutt.ly`, `rb.gy`, `shorturl.at`, `ow.ly`).
  - `URL_DYNAMIC_DNS` (`18` pts, `lexical`): dynamic DNS / ephemeral tunnel hosts (`duckdns.org`, `ngrok-free.app`, `ngrok.io`, `trycloudflare.com`, `serveo.net`, `no-ip.com`, `hopto.org`, `zapto.org`) — especially risky with lures.
  - `URL_RISKY_PAYLOAD` (`20` pts, `lexical`): direct links ending in `.apk`, `.exe`, `.scr`, `.msi`, `.bat`, `.ps1`, `.hta`, `.vbs`, `.iso`, `.dmg` on non-allowlisted hosts.
  - `URL_HIGH_ENTROPY_SUBDOMAIN` (`14` pts, `lexical`): long random-looking leftmost subdomain (≥16 chars, Shannon entropy ≥3.7) **only when combined** with a credential/payment lure word in URL (avoids flagging CDN/tracking subdomains!).
  - `URL_AT_OBFUSCATION` / double-slash redirect already blocked or normalized; add check for raw path-embedded `https://` brand URLs (`URL_EMBEDDED_URL_LURE`, `16` pts when lure + unrelated host present).
  - Expand `ABUSED_SUFFIXES` (e.g., add `tk`, `ml`, `ga`, `cf`, `gq`, `cfd`, `sbs`, `rest`, `quest`, `cam`, `monster`, `loan`, `support` — exclude broad ccTLDs like `.ru`/`.cn`/`.in` to avoid bias/false positives!).
- **Email live link enrichment (opt-in, rate-limit-aware):**
  - Add `enrich_links: bool = False` to `EmailScanRequest` (`POST /api/v1/email-scan`). When `true` and backend is live, extract up to **3** unique non-allowlisted HTTP/HTTPS URLs from the message (deduplicated by registrable domain where appropriate) and run a lightweight throttled enrichment path (local lexical + Kaggle historical + RDAP/WHOIS + VT URL lookup, deduping domain VT lookups and respecting a shared `12s` budget; returning `"Rate limited"` gracefully on VT 429). Never sends raw email bodies to any external API!
  - Scoring family: place live link verdicts in their own `live_url_reputation` family (`CAPS["live_url_reputation"] = 80`) in `app/email_policy.py` so a confirmed live `MALICIOUS` URL (`EMAIL_LIVE_MALICIOUS_LINK`, **80 pts**) immediately reaches `HIGH_CONFIDENCE_PHISHING` and a `SUSPICIOUS` URL (`EMAIL_LIVE_SUSPICIOUS_LINK`, **35 pts**) reaches `SUSPICIOUS` without fighting the 70-pt `email` family cap.
- **Backend capabilities endpoint (`GET /api/v1/capabilities`):**
  - Returns booleans only (never secret values!): `{"mode": "live", "version": "8.0.0", "virustotal": bool, "vt_share": bool, "vt_submit": bool, "whois_api": "whoisxml"|"ip2whois"|"apilayer"|null, "webrisk": bool, "urlscan": bool, "abuseipdb": bool, "abusech": bool, "malshare": bool, "ai_summary": bool}`.
  - Used by the UI to show exact live provider status cleanly and to detect Live Backend vs Static GitHub Pages mode.

### 4. Rebuilt Multi-Mode UI (`static/index.html`, `static/workbench.css`, `static/workbench.js`, `static/engine.js`)
- Preserve the dark SOC aesthetic of v7.x (`workbench.css`) while upgrading layout and restoring all modes via accessible tabs:
  1. **URL / Domain / IP** (primary tab) — input + offline toggle + VirusTotal engine bar (malicious/suspicious/harmless/undetected breakdown) + WHOIS/RDAP dossier card + Threat Intelligence source matrix + Kaggle ML context meter + Findings/Evidence timeline + Score contributions + Exports (JSON, SIEM, Sigma/SPL/KQL/YARA picker).
  2. **Email / .EML** — raw paste + `.eml` upload (50 KB limit) + optional **"Enrich links with live APIs"** toggle (enabled only when connected to live backend) + Findings + JSON/PDF/SIEM exports.
  3. **HTML Sample** — paste inert HTML + optional context URL + "Load training sample" button + DOM forensics findings.
  4. **File Hash** — MD5/SHA-1/SHA-256 lookup against **VirusTotal Files** + **MalShare** (clearly notes live backend required when on GitHub Pages).
  5. **Bulk Scan** — up to 8 indicators (newline-separated) with summary table, verdicts, scores, and WHOIS age.
  6. **WHOIS Lookup** — dedicated domain/URL WHOIS & RDAP lookup card (works on **both** GitHub Pages via `rdap.org` AND live backend with full WhoisXML/IP2WHOIS/APILayer + port-43 fallback!).
- **Runtime Mode Indicator + Backend Connection Modal (settled as best practice: Option 2A):**
  - On load, probe `/api/v1/capabilities` (relative URL). If unreachable or `404`, check `localStorage.getItem("phishmatrix_backend_url")` (user-supplied HTTPS or `http://127.0.0.1` / `http://localhost` URL; optional bearer token stored in `sessionStorage` only, never persisted to git or `localStorage` by default). If neither responds, enter **Static GitHub Pages Mode**.
  - Update `app/middleware.py`:
    - Add `/api/v1/virustotal` and `/api/v1/whois` to `SCAN_POSTS`.
    - Keep FastAPI's CSP strictly `connect-src 'self'` (the custom remote backend switcher applies to the Static GitHub Pages build, not the FastAPI-served origin).
    - When `PHISHMATRIX_CORS_ORIGINS` is configured (exact origin strings, e.g., `https://ayushkp930.github.io`, never `*`): handle `OPTIONS` preflight, allow matching origins past the `Sec-Fetch-Site` and `Origin != Host` guards, and echo `Access-Control-Allow-Origin` + `Access-Control-Allow-Headers: Content-Type, Authorization` + `Vary: Origin`.
    - When `PHISHMATRIX_API_TOKEN` is configured: require `Authorization: Bearer <token>` (compared via `hmac.compare_digest`) on **cross-origin** scan `POST`s (and optionally on all `/api/v1/*` scan `POST`s when `Origin` doesn't match `Host`), protecting API quotas if a Codespaces port is made public. Same-origin FastAPI UI (`localhost:8000`) continues working without requiring a token.
  - Display a subtle mode pill in the top bar: `Live API · VT + WHOIS` or `GitHub Pages · Browser + RDAP`, clicking opens a small drawer showing configured providers, custom Backend URL + optional session token field (shown in Static mode), and one-click instructions for Local/Codespaces live setup.
- **Client-side JS Detection Engine (`static/engine.js`) — compact high-signal port:**
  - Target parity: compact single-module browser engine covering core phishing rules and clean plain/single-level MIME emails (no multi-megabyte Python `unicodedata.name()` script tables or full nested RFC-5322 MIME clone; full fidelity remains in the Python backend).
  - Loads `./data/url_model.json` and `./data/confusables-18.json` (relative paths so GitHub Pages subpath `/PhishMatrix/` works flawlessly!).
  - Ports core deterministic logic cleanly:
    - URL normalization/defanging/basic non-public IP blocking
    - Full URL lexical & `URL_BRANDS` + Unicode 18.0 confusables skeleton matching + shortener/dynamic-DNS/payload/entropy rules
    - Exact 15-feature `url_model.json` logistic regression scorer
    - Live browser **RDAP lookup** (`https://rdap.org/domain/{root}`, handling `404`/`429`/CORS/network errors cleanly, extracting registrar, creation/updated/expiry dates, age, EPP status, nameservers, DNSSEC, and scoring `NRD_24H` / `NRD_30D` / `WHOIS_HOLD_STATUS` / `WHOIS_SHORT_LIFESPAN`)
    - Email header/body/link/BEC/Unicode analyzer (headers, Reply-To mismatch, link-label mismatch, attachments, double extensions, single-level quoted-printable/base64 decoding, credential/payment urgency rules, confusable skeleton checks)
    - Inert HTML analyzer via `DOMParser` (cross-origin password/OTP forms, webhook forms, link mismatches, ClickFix clipboard patterns, insecure HTTP passwords)
    - File hash validation (in static mode displays safe guidance + direct VirusTotal web lookup link without leaking key)
    - Bulk scan (up to 8, running JS engine + RDAP with concurrency limit of 3 to avoid `rdap.org` 429s)
    - JSON case export + basic Sigma/Splunk/Sentinel/YARA hunting template generator.
  - Verified via a Node parity test script covering core benign + phishing URL/HTML/email fixtures.
  - **PDF export:** works server-side via ReportLab on live backend; in static GitHub Pages mode, opens clean print-ready HTML view (`window.print()`) with a clear button label (`Print / Save PDF`).

### 5. GitHub-Only Deployment & Developer Experience
- **`scripts/build_pages.py`:** Copies `static/*` into `_site/` and adds `_site/data/url_model.json` and `_site/data/confusables-18.json` (plus `.nojekyll`), rewriting `/static/` asset URLs to relative `./` paths so hosting at `https://<user>.github.io/<repo>/` works with zero broken paths (while FastAPI continues serving `/` and `/static/` cleanly!). Actually cleaner: use relative paths (`./workbench.css`, `./workbench.js`, `./engine.js`) directly in `static/index.html` and mount/serve them properly in FastAPI via a static route or keep `static/` prefix rewritten in `build_pages.py` — builder call: **keep FastAPI's `/static/` untouched and let `build_pages.py` rewrite `/static/` → `./` and `./data/` cleanly**, ensuring zero breakage for FastAPI tests!
- **`.github/workflows/pages.yml`:** Triggers on push to `main` (and `workflow_dispatch`), runs `python scripts/build_pages.py`, uploads `_site` via `actions/upload-pages-artifact@v3`, and deploys via `actions/deploy-pages@v4`.
- **`.github/workflows/ci.yml`:** Keep pytest suite + add a smoke check running `python scripts/build_pages.py` and verifying output files exist (and `node --check` on `static/*.js` if Node is available).
- **`.devcontainer/devcontainer.json`:** Python 3.11 devcontainer, installs `requirements.txt`, forwards port `8000`, prints clear instructions for setting `VT_API_KEY`, `PHISHMATRIX_VT_SHARE=1`, and optional `WHOISXML_API_KEY` / `IP2WHOIS_API_KEY` / `APILAYER_WHOIS_API_KEY` via Codespaces Secrets or `.env`.
- **Clean up Vercel config:** Remove `vercel.json` / `.vercelignore` and update `README.md` to document GitHub Pages + Local + GitHub Codespaces (zero Vercel).
- **`.env.example`:** Add `WHOISXML_API_KEY`, `IP2WHOIS_API_KEY`, `APILAYER_WHOIS_API_KEY`, `PHISHMATRIX_VT_URL_QUERY_SHARE=0`, `PHISHMATRIX_VT_SUBMIT=0`, `PHISHMATRIX_CORS_ORIGINS=`, `PHISHMATRIX_API_TOKEN=`, with concise comments.

## What's Left to the Builder
- Exact wording/layout polish of UI cards, tab icons, spacing, and mobile breakpoints (consulting `modern-web-guidance` for accessible tabs, dialogs, and forms).
- Exact public suffix heuristic helper in `static/engine.js` (small curated multi-part suffix list like `.co.in`, `.gov.in`, `.ac.in`, `.co.uk`, `.org.uk`, `.com.au`, `.net.au`, `.co.jp`, `.com.br` — no multi-megabyte PSL bundle needed in browser).
- Exact Shannon entropy threshold tuning and brand list entries so all existing benign regression tests pass with zero false positives.
- Test coverage: unit tests for VT URL/domain/IP/hash mocking (404, 200 malicious/weak/clean, 429, submit opt-in), WHOIS API providers (WhoisXML, IP2WHOIS, APILayer, `rdap.org` safe single-hop redirect, EPP `clientHold`, short lifespan, expanded port-43 map), new URL heuristics, `enrich_links` email flag, `/api/v1/capabilities`, CORS opt-in, `scripts/build_pages.py`, and smoke-testing `static/engine.js` under Node or headless checks.

## Summary of Calls Made (User Approved "jo best ho wo kro")
1. **VirusTotal privacy (Option 1A):** `PHISHMATRIX_VT_SHARE=0` stays opt-in; `=1` enables domain/IP/hash + path-only exact URL lookups (queries stripped unless `PHISHMATRIX_VT_URL_QUERY_SHARE=1`). Active URL submit (`PHISHMATRIX_VT_SUBMIT=1`) stays off by default.
2. **Cross-origin auth (Option 2A):** `PHISHMATRIX_CORS_ORIGINS` explicit allowlist (no `*`) + optional `PHISHMATRIX_API_TOKEN` bearer token (stored in browser `sessionStorage` only) for cross-origin POSTs. FastAPI CSP remains `connect-src 'self'`.
3. **VT freshness & `suspicious == 1`:** Cached VT URL `0/0` scans count as `CLEAN` only if `last_analysis_date` is within 30 days; older scans remain `INCONCLUSIVE` (`"Stale no match"`). `malicious == 0, suspicious == 1` returns `"Weak signal"` (`0` pts, `INCONCLUSIVE`).
4. **Email `enrich_links` scoring & throttling:** Separate `live_url_reputation` family (cap `80`) with `EMAIL_LIVE_MALICIOUS_LINK` = `80` pts (`HIGH_CONFIDENCE_PHISHING`) and `EMAIL_LIVE_SUSPICIOUS_LINK` = `35` pts (`SUSPICIOUS`). Throttled to max 3 unique non-allowlisted links within a 12s budget.
5. **Split brand catalogues:** Existing 14 `BRANDS` stay conservative for `email_identity.py`; expanded ~45 `URL_BRANDS` apply to URL lexical checks.
6. **Compact JS port (`static/engine.js`):** High-signal browser port covering core URL/HTML/RDAP/email rules + single-level MIME decoding, verified with a Node fixture test.
7. **Remove `vercel.json` & `.vercelignore`:** Pure GitHub-only repo (Pages + Codespaces + Local).
8. **Static mode email PDF button:** Uses browser `Print / Save PDF` instead of bundling a heavy JS PDF library.
9. **No browser-side VirusTotal API key box:** Omitted because VT v3 blocks browser CORS and storing keys client-side is unsafe.
10. **Workspace path:** Rebuild in `C:\Users\ayush\.gemini\antigravity\scratch\PhishMatrix` (copied cleanly once approved; no auto-push to GitHub unless requested).
