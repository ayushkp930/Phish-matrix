# PhishMatrix 8.0 Hybrid Rebuild Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rebuild PhishMatrix into v8.0.0 — a GitHub-only hybrid phishing triage platform with exact-URL VirusTotal v3, multi-tier HTTPS WHOIS/RDAP lookup, higher-accuracy URL/email detection, a restored multi-mode dark SOC console, and an auto-deployed GitHub Pages static app (zero Vercel).

**Architecture:** The Python FastAPI backend (`app/`) runs locally or in GitHub Codespaces with full secret-backed VirusTotal v3, HTTPS WHOIS APIs, RDAP + expanded port-43 WHOIS, opt-in email live link enrichment, CORS allowlist + optional bearer token auth, and `/api/v1/capabilities`. A compact client-side JS engine (`static/engine.js`) plus `scripts/build_pages.py` powers the GitHub Pages static site (`_site/`), combining local URL/HTML/email detection with live browser RDAP (`https://rdap.org/domain/{root}`).

**Tech Stack:** Python 3.11+ (FastAPI, httpx, pydantic, idna, tldextract, dnspython, reportlab, beautifulsoup4, pytest), vanilla HTML/CSS/ES modules (native `<dialog>`, accessible `<div role="tablist">`, `DOMParser`), GitHub Actions (CI + Pages), Dev Containers (Codespaces).

**Spec:** `docs/superpowers/specs/2026-12-22-phishmatrix-hybrid-rebuild-design.md`

## Global Constraints

- Version string updated to `"8.0.0"` in `app/scoring.py` (`VERSION`).
- Zero Vercel runtime files (`vercel.json`, `.vercelignore` removed); zero committed API keys anywhere.
- Existing env var names preserved; add only `WHOISXML_API_KEY`, `IP2WHOIS_API_KEY`, `APILAYER_WHOIS_API_KEY`, `PHISHMATRIX_VT_URL_QUERY_SHARE`, `PHISHMATRIX_VT_SUBMIT`, `PHISHMATRIX_CORS_ORIGINS`, `PHISHMATRIX_API_TOKEN`.
- Default `PHISHMATRIX_VT_SHARE=0`, `PHISHMATRIX_VT_URL_QUERY_SHARE=0`, `PHISHMATRIX_VT_SUBMIT=0`.
- `app/engines/provider_http.py` stays HTTPS-only, `follow_redirects=False`, 512 KiB cap, 4s timeout; only `rdap.org` performs one manually validated HTTPS redirect hop passing `trusted_registry_base()`.
- FastAPI CSP stays `connect-src 'self'` with no `'unsafe-inline'`.
- Existing benign regression suites (`test_offline_precision.py`, `test_email_forensics.py`) stay green with zero new false positives.
- Local testing only — **do not push to GitHub** until explicitly instructed by the user.

## Review Focus

1. **VT base64url query leak:** Calling `virustotal_url` with `?token=secret` when `PHISHMATRIX_VT_URL_QUERY_SHARE=0` must decode the requested `url_id` to the query-free URL, never transmitting `?token=secret` — verified in Task 1.
2. **Stale VT `0/0` cache & `suspicious=1`:** A VT URL response with `malicious=0, suspicious=0` dated 45 days ago must report `"Stale no match"` and stay `INCONCLUSIVE` (never `CLEAN`); `malicious=0, suspicious=1` must return `"Weak signal"` with 0 pts and stay `INCONCLUSIVE` — verified in Task 1.
3. **`rdap.org` unsafe redirect target:** If `rdap.org` returns `302 Location: http://127.0.0.1/domain/x` or `https://evil.local/domain/x`, `lookup_whois_rdap` must reject the hop without requesting it — verified in Task 2.
4. **Cross-origin auth bypass / preflight:** When `PHISHMATRIX_CORS_ORIGINS=https://ayushkp930.github.io` and `PHISHMATRIX_API_TOKEN=secret`, an `OPTIONS` preflight succeeds without a token, a cross-origin `POST` without/wrong token returns `401`, an unlisted `Origin` returns `403`, and a same-origin `localhost` `POST` without a token succeeds — verified in Task 5.
5. **Subpath & XSS safety in `static/engine.js`:** Parsing malicious HTML/email snippets containing `<img src=x onerror=alert(1)>` in `engine.js` and `build_pages.py` rewriting `/static/` → `./` must never inject raw HTML or break relative `./data/*.json` loading — verified in Tasks 6 & 7.

---

### Task 1: Scoring Rules & VirusTotal v3 URL/Domain/IP/Hash Engine

**Files:**
- Modify: `app/scoring.py`
- Modify: `app/engines/threat_intel.py`
- Modify: `app/orchestrator.py`
- Modify: `test_providers.py`, `test_phishmatrix.py`
- Test: `test_v8_virustotal.py`

**Interfaces:**
- Produces:
  - `VERSION = "8.0.0"` in `app/scoring.py`, plus new rule IDs: `TI_VT_URL_WEAK` (`30`, `url_reputation`), `TI_VT_DOMAIN_WEAK` (`15`, `domain_reputation`), `TI_HASH_VT_CONFIRMED` (`70`, `file_reputation`, cap raised to `70`, added to `strong` check in `assess()`), `WHOIS_HOLD_STATUS` (`25`, `registration`, cap raised to `50`), `WHOIS_SHORT_LIFESPAN` (`10`, `registration`), `URL_SHORTENER` (`8`, `lexical`), `URL_DYNAMIC_DNS` (`18`, `lexical`), `URL_RISKY_PAYLOAD` (`20`, `lexical`), `URL_HIGH_ENTROPY_SUBDOMAIN` (`14`, `lexical`), `URL_EMBEDDED_URL_LURE` (`16`, `lexical`).
  - `vt_url_id(url: str) -> str`
  - `async virustotal_url(client, url: str) -> dict`
  - `async virustotal_file(client, digest: str) -> dict`
  - `async virustotal_lookup(client, indicator: str, kind: str = "auto") -> dict`
  - `query_all_threat_feeds(client, url, domain, ip)` now includes `"virustotal_url"` alongside `"virustotal"`.

- [ ] **Step 1: Write failing tests in `test_v8_virustotal.py`** covering: `vt_url_id`, query stripping when `PHISHMATRIX_VT_URL_QUERY_SHARE=0` vs included when `=1`, malicious >=2 (`Match`), malicious==1 or suspicious>=2 (`Weak signal · scored` / mapped to `TI_VT_URL_WEAK`), malicious==0 & suspicious==1 (`Weak signal`, not `CLEAN`), fresh vs 45-day-old `0/0` (`No match` vs `Stale no match`), `PHISHMATRIX_VT_SUBMIT=1` submit+poll+pending on 404, `virustotal_file` hash scoring (2+ -> `Match`, 5+ -> `Confirmed`), `reputation_coverage()` honoring fresh `virustotal_url` `No match` (and rejecting query-stripped URLs when input had query!), and `POST /api/v1/virustotal`.
- [ ] **Step 2: Run pytest on `test_v8_virustotal.py` to confirm RED.**
- [ ] **Step 3: Implement `app/scoring.py` rule/version updates, `app/engines/threat_intel.py` VT v3 helpers & scoring, and `app/orchestrator.py` integration.**
- [ ] **Step 4: Update `test_providers.py` & `test_phishmatrix.py` VT assertions for the new `virustotal_url` path-only default; run full `pytest -q` and confirm GREEN.**
- [ ] **Step 5: Commit Task 1.**

---

### Task 2: Multi-Tier WHOIS / RDAP Lookup Engine

**Files:**
- Modify: `app/engines/forensics.py`
- Modify: `app/orchestrator.py` (wire `WHOIS_HOLD_STATUS` & `WHOIS_SHORT_LIFESPAN` findings)
- Test: `test_v8_whois.py`

**Interfaces:**
- Produces:
  - Expanded `WHOIS_SERVERS` (25+ TLDs)
  - `async lookup_whois_rdap(client, domain) -> dict` returning backward-compatible fields plus `updated_date`, `registrar_iana_id`, `status` (list, max 10), `dnssec`, `registrant_org`, `registrant_country`, `registration_lifespan_days`, `lookup_chain` (list of `{source, status}`).
  - Safe single-hop `rdap.org` redirect check reusing `trusted_registry_base()`.
  - HTTPS WHOIS API parsers: `WHOISXML_API_KEY`, `IP2WHOIS_API_KEY`, `APILAYER_WHOIS_API_KEY`.

- [ ] **Step 1: Write failing tests in `test_v8_whois.py`** covering: WhoisXML parsing, IP2WHOIS parsing, APILayer WHOIS parsing, safe single-hop `rdap.org` redirect follow, unsafe `rdap.org` redirect rejection (`http://127.0.0.1/...`, `https://evil.local/...`), EPP `clientHold` / `serverHold` -> `WHOIS_HOLD_STATUS`, new domain with <=370 day lifespan -> `WHOIS_SHORT_LIFESPAN`, expanded `WHOIS_SERVERS` entries, and `registration` cap (50 max, cannot reach `MALICIOUS` alone).
- [ ] **Step 2: Run pytest on `test_v8_whois.py` to confirm RED.**
- [ ] **Step 3: Implement multi-tier lookup in `app/engines/forensics.py` and WHOIS rules wiring in `app/orchestrator.py`.**
- [ ] **Step 4: Run `pytest -q` and confirm GREEN.**
- [ ] **Step 5: Commit Task 2.**

---

### Task 3: Accuracy Upgrades — Confusables, `URL_BRANDS`, New URL Heuristics

**Files:**
- Modify: `app/engines/heuristics.py`
- Modify: `app/email_identity.py` (keep importing conservative `BRANDS` explicitly, verified unchanged!)
- Test: `test_v8_heuristics.py`

**Interfaces:**
- Produces:
  - `URL_BRANDS` (~45 global + Indian brands) separate from conservative `BRANDS` (14 brands for email identity).
  - Full Unicode 18.0 confusables skeleton helper loaded via `app/email_unicode.py` / `app/confusables-18.json`.
  - Rules emitted: `URL_SHORTENER`, `URL_DYNAMIC_DNS`, `URL_RISKY_PAYLOAD`, `URL_HIGH_ENTROPY_SUBDOMAIN`, `URL_EMBEDDED_URL_LURE`, expanded `ABUSED_SUFFIXES`.

- [ ] **Step 1: Write failing tests in `test_v8_heuristics.py`** covering: new brands (e.g., `docusign`, `binance`, `irctc`, `incometax`, `uidai`, `dhl`), Unicode confusable beyond the old 11-char map, URL shortener (`bit.ly`), dynamic DNS (`my-bank-login.duckdns.org`), risky payload (`https://evil.example/update.apk`), high-entropy subdomain with lure vs benign CDN subdomain without lure, embedded `https://` brand URL in path, and confirming `BRANDS` still has the conservative 14 email brands.
- [ ] **Step 2: Run pytest on `test_v8_heuristics.py` to confirm RED.**
- [ ] **Step 3: Implement upgrades in `app/engines/heuristics.py`.**
- [ ] **Step 4: Run `pytest -q` and `python -m scripts.evaluate_rules` and verify all existing precision/email tests stay GREEN.**
- [ ] **Step 5: Commit Task 3.**

---

### Task 4: Opt-in Email Live Link Enrichment

**Files:**
- Modify: `app/email_policy.py` (add `EMAIL_LIVE_MALICIOUS_LINK`, `EMAIL_LIVE_SUSPICIOUS_LINK`, `live_url_reputation` family cap `80`)
- Modify: `app/orchestrator.py` (add `async enrich_email_links(urls: list[str]) -> dict`)
- Modify: `app/main.py` (`EmailScanRequest.enrich_links: bool = False`)
- Test: `test_v8_email_enrich.py`

**Interfaces:**
- Produces:
  - `enrich_email_links(urls: list[str]) -> tuple[list[dict], list[dict]]` — checks up to 3 unique non-allowlisted HTTP/HTTPS URLs, dedupes registrable domain VT checks, 12s total timeout, returns `(link_enrichment_rows, extra_findings)` without ever sending raw email bodies externally.

- [ ] **Step 1: Write failing tests in `test_v8_email_enrich.py`** covering: `enrich_links=False` makes zero outbound calls, `enrich_links=True` with mocked live `MALICIOUS` URL hits `HIGH_CONFIDENCE_PHISHING` (80 pts), `SUSPICIOUS` URL hits `SUSPICIOUS` (35 pts), max 3 links enforced, allowlisted roots skipped, VT 429 handled gracefully as `"Rate limited"`.
- [ ] **Step 2: Run pytest on `test_v8_email_enrich.py` to confirm RED.**
- [ ] **Step 3: Implement `app/email_policy.py`, `app/orchestrator.py`, and `app/main.py` wiring.**
- [ ] **Step 4: Run `pytest -q` and confirm GREEN.**
- [ ] **Step 5: Commit Task 4.**

---

### Task 5: API Endpoints (`/whois`, `/virustotal`, `/capabilities`, VT Hash) & CORS/Auth Middleware

**Files:**
- Modify: `app/middleware.py`
- Modify: `app/main.py`
- Test: `test_v8_api.py`

**Interfaces:**
- Produces:
  - `POST /api/v1/whois` (`{"target": str}`)
  - `POST /api/v1/virustotal` (`{"indicator": str, "type": "auto"|"url"|"domain"|"ip"|"hash"}`)
  - `GET /api/v1/capabilities` (booleans + `whois_api` name, zero secret values)
  - Enhanced `POST /api/v1/hash-lookup` querying both MalShare and VirusTotal Files (when `PHISHMATRIX_VT_SHARE=1`).
  - `WorkbenchMiddleware`: `SCAN_POSTS` updated, `PHISHMATRIX_CORS_ORIGINS` exact-origin allowlist + `OPTIONS` preflight, `PHISHMATRIX_API_TOKEN` bearer check (`hmac.compare_digest`) on cross-origin scan POSTs, CSP stays `connect-src 'self'`.

- [ ] **Step 1: Write failing tests in `test_v8_api.py`** covering: `/api/v1/capabilities` returns no secret strings, `/api/v1/whois` for domain/URL/IP/invalid, `/api/v1/virustotal` for URL/domain/hash/disabled, `/api/v1/hash-lookup` combining MalShare + VT confirmed malware (`MALICIOUS` 70 pts), CORS preflight + allowed origin + blocked origin + bearer token `401` on cross-origin POST vs same-origin no-token `200`.
- [ ] **Step 2: Run pytest on `test_v8_api.py` to confirm RED.**
- [ ] **Step 3: Implement `app/middleware.py` and `app/main.py`.**
- [ ] **Step 4: Run `pytest -q` and confirm GREEN.**
- [ ] **Step 5: Commit Task 5.**

---

### Task 6: Client-Side JS Detection Engine (`static/engine.js`) & Node Verification

**Files:**
- Create: `static/engine.js`
- Create: `tests/test_engine_js.mjs`

**Interfaces:**
- Produces ES module exports in `static/engine.js`:
  - `loadData(baseUrl)`: loads `./data/url_model.json` & `./data/confusables-18.json`
  - `analyzeUrlLocal(rawInput, { model, confusables })`
  - `lookupRdapBrowser(domain)` (queries `https://rdap.org/domain/{root}`, safe error/429 handling)
  - `investigateUrlBrowser(rawInput, options)`
  - `analyzeEmailLocal(rawEmail, { confusables })` (headers, Reply-To, link-label mismatch, single-level QP/base64 MIME, attachments, double ext, BEC/credential rules, confusables)
  - `analyzeHtmlLocal(html, contextUrl)` (inert `DOMParser` / safe fallback parser in Node)
  - `validateHash(hash)`
  - `buildHuntingRules(result)` (Sigma, Splunk, Sentinel KQL, YARA)

- [ ] **Step 1: Write failing Node test suite `tests/test_engine_js.mjs`** covering URL benign/phishing/confusable/shortener/dynamic-DNS/payload/entropy, exact `url_model.json` score calculation, email benign vs BEC vs credential portal vs double extension vs XSS-escaped snippet, HTML cross-origin form/ClickFix/webhook, RDAP parser (mocked `fetch`: fresh domain, `clientHold`, short lifespan, `429`), and hash validation.
- [ ] **Step 2: Run `node tests/test_engine_js.mjs` to confirm RED.**
- [ ] **Step 3: Implement `static/engine.js`.**
- [ ] **Step 4: Run `node tests/test_engine_js.mjs` and `node --check static/engine.js` to confirm GREEN.**
- [ ] **Step 5: Commit Task 6.**

---

### Task 7: Multi-Mode Dark SOC Console (`static/index.html`, `workbench.css`, `workbench.js`)

**Files:**
- Modify: `static/index.html`
- Modify: `static/workbench.css`
- Modify: `static/workbench.js`

**Design standards (Modern Web Guidance):**
- Accessible tabs (`role="tablist"` / `<button type="button">` / `aria-selected` / `hidden="until-found"` with `beforematch` sync, no `aria-controls`, border underline indicator, single scrollable row on narrow viewports, keyboard ArrowLeft/Right/Home/End support).
- Native `<dialog id="settings-dialog" closedby="any" aria-labelledby="settings-title">` with `showModal()`, `overscroll-behavior: contain`, light-dismiss `pointerdown`/`pointerup` fallback, and `<form method="dialog">`.
- Zero `innerHTML` with untrusted data (`textContent` / safe DOM builders only). Zero inline scripts/styles (strict CSP compliance!).

- [ ] **Step 1: Update `static/index.html`, `static/workbench.css`, and `static/workbench.js`** with all 6 tabs (URL/Domain/IP, Email/.EML, HTML Sample, File Hash, Bulk Scan, WHOIS Lookup), VT engine breakdown meter, WHOIS/RDAP dossier card, Threat Intel source matrix, Kaggle ML gauge, Email `enrich_links` toggle, Print/Save PDF fallback in static mode, Live vs GitHub Pages mode pill + connection/settings `<dialog>`.
- [ ] **Step 2: Verify JS syntax (`node --check static/workbench.js static/engine.js`), run `pytest -q`, and run a live local Uvicorn smoke test probing `/`, `/health`, `/api/v1/capabilities`, `/api/v1/scan` (offline), `/api/v1/whois` (invalid/IP), `/api/v1/virustotal` (disabled/status), `/api/v1/email-scan`, `/api/v1/html-scan`, `/api/v1/bulk-scan`.**
- [ ] **Step 3: Commit Task 7.**

---

### Task 8: GitHub-Only Packaging, Pages Build, Workflows, Codespaces & Final Verification

**Files:**
- Create: `scripts/build_pages.py`
- Create: `.github/workflows/pages.yml`
- Create: `.devcontainer/devcontainer.json`
- Modify: `.github/workflows/ci.yml`
- Modify: `.env.example`
- Modify: `README.md`
- Modify: `SECURITY.md`
- Delete: `vercel.json`, `.vercelignore`
- Test: `test_v8_pages_build.py`

- [ ] **Step 1: Write failing test `test_v8_pages_build.py`** verifying `build_pages.py` produces `_site/index.html`, `_site/.nojekyll`, `_site/engine.js`, `_site/workbench.js`, `_site/workbench.css`, `_site/data/url_model.json`, `_site/data/confusables-18.json`, rewrites `/static/` to `./` cleanly, contains zero absolute `/static/` refs, and leaks zero `.env` or secret files.
- [ ] **Step 2: Run pytest on `test_v8_pages_build.py` to confirm RED.**
- [ ] **Step 3: Implement `scripts/build_pages.py`, `.github/workflows/pages.yml`, `.devcontainer/devcontainer.json`, update `.github/workflows/ci.yml`, `.env.example`, `README.md`, `SECURITY.md`, remove `vercel.json` & `.vercelignore`.**
- [ ] **Step 4: Run full verification: `pytest -q`, `node tests/test_engine_js.mjs`, `python -m scripts.evaluate_rules`, `python scripts/build_pages.py`, verify `_site/` serves cleanly in a local HTTP server test, verify `git status` & `git diff --stat` (no push!).**
- [ ] **Step 5: Commit Task 8.**
