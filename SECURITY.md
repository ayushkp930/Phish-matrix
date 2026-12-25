# PhishMatrix security

## Application controls

- A submitted URL is parsed and assessed as an indicator. The server does not connect to its web origin, follow its redirects or retrieve HTML, files or screenshots. The optional DNS lookup is a resolver query and rejects non-public answers. Network enrichment uses known registry or contracted provider endpoints with TLS verification, provider response limits and HTTP deadlines.
- The frontend uses `textContent` and DOM methods to display untrusted values as text. The same-origin content security policy disables inline scripts, plugins, framing and cross-origin requests from the dashboard.
- JSON request bodies have a 128 KiB limit, an intake timeout and individual field limits. Scan API calls have process-local request and concurrency limits. Use upstream quotas or authentication for shared or public installations since serverless instances have independent counters.
- Email and HTML inputs are treated as untrusted evidence. They are neither executed nor sent to an AI service. Cases remain in browser memory until exported or cleared. Paste headers are not proof of sender authentication.
- The **LOL** honeypot returns HTTP 418 on selected probes. It logs a generic category and does not reflect submitted payloads. It is a supplementary detection control.
- **VirusTotal v3 privacy boundary:** `PHISHMATRIX_VT_SHARE` defaults to `0`. When set to `1`, domain, IP, file hash, and **query-free** exact URL lookups (`scheme://host[:port]/path`) are permitted. URL query parameters remain local unless `PHISHMATRIX_VT_URL_QUERY_SHARE=1` is set. Active URL submission on `404` requires `PHISHMATRIX_VT_SUBMIT=1`. Fresh `0/0` cached URL scans clear a URL to `CLEAN` only if analyzed within the last 30 days and no query/fragment was excluded.
- **RDAP redirect safety:** Authoritative RDAP and `rdap.org` lookups never follow arbitrary redirects. `rdap.org` performs at most one manually verified HTTPS redirect hop to a non-IP, public registry hostname.
- **Cross-origin access & bearer token auth:** FastAPI's CSP remains `connect-src 'self'`. Cross-origin `POST` calls to scan routes are rejected with `403` unless the exact origin appears in `PHISHMATRIX_CORS_ORIGINS` (wildcards are ignored). When `PHISHMATRIX_API_TOKEN` is set, cross-origin `POST` requests require `Authorization: Bearer <token>` compared in constant time via `hmac.compare_digest`.
- Keep secrets in `.env` locally or GitHub Codespaces Secrets — never in git or client-side GitHub Pages JS. The example file contains placeholders only.

These controls and tests cover selected failure modes. Public production use also requires maintained dependencies, controlling outbound traffic at the hosting layer, secure reverse-proxy configuration, and review against the deployment environment.

## Reporting

Send reports privately to the repository maintainer. Describe the affected version, impact, and relevant evidence, with sensitive values removed. Use an isolated test instance and keep public production endpoints out of your validation.
