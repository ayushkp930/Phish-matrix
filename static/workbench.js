import {
  analyzeEmailLocal,
  analyzeHtmlLocal,
  buildHuntingRules,
  investigateUrlBrowser,
  loadData,
  lookupRdapBrowser,
  validateHash,
} from "./engine.js";

const $ = (id) => document.getElementById(id);

const SAMPLES = {
  url: "https://sbi-kyc-update.xyz/verify",
  email:
    "From: Accounts Payable <desk@gmail.com>\nSubject: Urgent Remittance Update\n\nPlease process payment by NEFT using our revised bank details.\nUrgent. We need to clear the dispatch hold within 2 hours.",
  html: '<form action="https://discord.com/api/webhooks/123/test"><input type="password" name="pw"></form><a href="https://collector.example/login">https://paypal.com/signin</a>',
  hash: "44d88612fea8a8f36de82e1278abb02f",
  bulk: "https://github.com/\nhttps://sbi-kyc-update.xyz/verify\nhttps://paypal-verify.pages.dev/\nhttps://bit.ly/3test",
  whois: "github.com",
};

const state = {
  mode: "url",
  runtime: "static", // "live" | "static"
  apiBase: "",
  caps: null,
  data: { model: null, confusables: null },
  current: null,
  history: [],
};

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "className") node.className = v;
    else node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function toneFor(verdict) {
  if (["MALICIOUS", "HIGH_CONFIDENCE_PHISHING", "LIKELY_PHISHING"].includes(verdict)) return "danger";
  if (["SUSPICIOUS", "LOW_SIGNAL"].includes(verdict)) return "warning";
  if (["CLEAN", "TRUSTED_ROOT", "LOW_RISK"].includes(verdict)) return "positive";
  return "neutral";
}

function setStatus(mode, text) {
  const node = document.querySelector(`[data-status="${mode}"]`);
  if (node) node.textContent = text;
}

function showError(msg) {
  const box = $("scan-error");
  box.textContent = msg;
  box.hidden = !msg;
}

function downloadFile(name, content, type = "application/json") {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function authHeaders() {
  const headers = { "Content-Type": "application/json" };
  const token = sessionStorage.getItem("phishmatrix_api_token") || "";
  if (state.apiBase && token) headers.Authorization = `Bearer ${token}`;
  return headers;
}

async function apiPost(path, payload) {
  const resp = await fetch(`${state.apiBase}${path}`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(payload),
  });
  const body = await resp.json().catch(() => ({ detail: `HTTP ${resp.status}` }));
  if (!resp.ok) {
    const err = new Error(body.detail || `Request failed (${resp.status}).`);
    err.status = resp.status;
    throw err;
  }
  return body;
}

function renderCapabilities() {
  const grid = $("caps-summary");
  grid.replaceChildren();
  const isLive = state.runtime === "live";
  const badge = $("open-settings");
  badge.classList.toggle("live", isLive);
  badge.classList.toggle("static", !isLive);
  $("mode-label").textContent = isLive ? "Live API · VT + WHOIS" : "GitHub Pages · Browser + RDAP";
  $("server-dot").className = `server-dot ${isLive ? "online" : "offline"}`;
  $("server-status").textContent = isLive ? "Live Backend" : "Browser Mode";
  $("server-version").textContent = isLive ? `v${state.caps?.version || "8.1.0"} · Zero-Key Ready` : "RDAP + Local ML";
  $("pack-link").hidden = !isLive;
  $("schema-link").hidden = !isLive;
  $("ioc-bar").hidden = !isLive;
  if (isLive) {
    $("pack-link").href = `${state.apiBase}/api/v1/rules/pack.zip`;
    $("schema-link").href = `${state.apiBase}/openapi.json`;
    refreshIocStatus();
  }
  $("remote-backend-box").hidden = isLive && !state.apiBase;

  const entries = isLive && state.caps
    ? [
        ["Engine Mode", `Live Python v${state.caps.version || "8.1.0"}`],
        ["Zero-Key Stack", "SQLite IOC + DoH + RDAP + ASN"],
        ["Keyless Intel", state.caps.keyless_intel ? "Active (backend)" : "Disabled"],
        ["VirusTotal API", state.caps.virustotal && state.caps.vt_share ? "Active" : "Optional (.env VT_API_KEY)"],
        ["HTTPS WHOIS API", state.caps.whois_api || "RDAP + Port-43 active"],
        ["Optional Feeds", "Configured via .env (backend only)"],
      ]
    : [
        ["Execution Mode", "Static GitHub Pages"],
        ["VirusTotal API", "Needs Python / Codespaces"],
        ["WHOIS / RDAP", "Live browser rdap.org"],
        ["URL/Email/HTML", "Local JS + ML model"],
      ];

  for (const [label, value] of entries) {
    grid.append(el("div", {}, el("strong", {}, label), el("span", {}, value)));
  }
}

async function probeBackend(baseUrl = "") {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2200);
    const resp = await fetch(`${baseUrl}/api/v1/capabilities`, { signal: controller.signal });
    clearTimeout(timer);
    if (!resp.ok) return null;
    const data = await resp.json();
    if (data && data.mode === "live") return data;
  } catch {}
  return null;
}

async function detectRuntime() {
  const localCaps = await probeBackend("");
  if (localCaps) {
    state.runtime = "live";
    state.apiBase = "";
    state.caps = localCaps;
    renderCapabilities();
    return;
  }
  const saved = (localStorage.getItem("phishmatrix_backend_url") || "").replace(/\/+$/, "");
  if (saved) {
    const remoteCaps = await probeBackend(saved);
    if (remoteCaps) {
      state.runtime = "live";
      state.apiBase = saved;
      state.caps = remoteCaps;
      renderCapabilities();
      return;
    }
  }
  state.runtime = "static";
  state.apiBase = "";
  state.caps = null;
  state.data = await loadData("./data").catch(() => ({ model: null, confusables: null }));
  renderCapabilities();
}

function selectTab(mode, { focus = false } = {}) {
  state.mode = mode;
  showError("");
  for (const tab of document.querySelectorAll('[role="tab"]')) {
    const active = tab.dataset.mode === mode;
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
    if (active && focus) {
      tab.focus();
      tab.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
    const panel = $(`panel-${tab.dataset.mode}`);
    if (panel) {
      if (active) panel.removeAttribute("hidden");
      else panel.setAttribute("hidden", "until-found");
    }
  }
}

function setupTabs() {
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  for (const tab of tabs) {
    tab.addEventListener("click", () => selectTab(tab.dataset.mode));
    tab.addEventListener("keydown", (event) => {
      const idx = tabs.indexOf(tab);
      let next = null;
      if (event.key === "ArrowRight") next = tabs[(idx + 1) % tabs.length];
      else if (event.key === "ArrowLeft") next = tabs[(idx - 1 + tabs.length) % tabs.length];
      else if (event.key === "Home") next = tabs[0];
      else if (event.key === "End") next = tabs[tabs.length - 1];
      if (next) {
        event.preventDefault();
        selectTab(next.dataset.mode, { focus: true });
      }
    });
    const panel = $(`panel-${tab.dataset.mode}`);
    if (panel) {
      panel.addEventListener("beforematch", () => selectTab(tab.dataset.mode));
    }
  }
}

function setupDialog() {
  const dialog = $("settings-dialog");
  const open = () => {
    $("remote-backend-box").hidden = state.runtime === "live" && !state.apiBase;
    $("backend-url").value = localStorage.getItem("phishmatrix_backend_url") || "";
    $("backend-token").value = sessionStorage.getItem("phishmatrix_api_token") || "";
    $("backend-msg").textContent = "";
    dialog.showModal();
  };
  $("open-settings").addEventListener("click", open);
  $("open-settings-hero").addEventListener("click", open);
  $("help-fab")?.addEventListener("click", open);
  $("org-switch-btn")?.addEventListener("click", open);

  // Light-dismiss fallback where closedby is unsupported
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOutside = false;
    dialog.addEventListener("pointerdown", (e) => { pressedOutside = outside(e); });
    dialog.addEventListener("pointerup", (e) => { if (pressedOutside && outside(e)) dialog.close(); });
  }

  $("save-backend").addEventListener("click", async () => {
    const url = $("backend-url").value.trim().replace(/\/+$/, "");
    const tok = $("backend-token").value.trim();
    if (!url) { $("backend-msg").textContent = "Enter a valid backend URL."; return; }
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== "https:" && !["127.0.0.1", "localhost", "[::1]"].includes(parsed.hostname)) {
        $("backend-msg").textContent = "Use HTTPS for remote backends (HTTP allowed on localhost only).";
        return;
      }
      if (parsed.username || parsed.password) {
        $("backend-msg").textContent = "Do not include credentials in the backend URL.";
        return;
      }
      const origin = parsed.origin;
      $("backend-msg").textContent = "Probing /api/v1/capabilities…";
      const caps = await probeBackend(origin);
      if (!caps) {
        $("backend-msg").textContent = "Backend unreachable or CORS not enabled for this origin.";
        return;
      }
      localStorage.setItem("phishmatrix_backend_url", origin);
      if (tok) sessionStorage.setItem("phishmatrix_api_token", tok);
      else sessionStorage.removeItem("phishmatrix_api_token");
      state.runtime = "live";
      state.apiBase = origin;
      state.caps = caps;
      renderCapabilities();
      $("backend-msg").textContent = `Connected to PhishMatrix v${caps.version}!`;
    } catch {
      $("backend-msg").textContent = "Invalid URL format.";
    }
  });

  $("clear-backend").addEventListener("click", () => {
    localStorage.removeItem("phishmatrix_backend_url");
    sessionStorage.removeItem("phishmatrix_api_token");
    detectRuntime();
    $("backend-msg").textContent = "Switched back to GitHub Pages mode.";
  });
}

function renderKeylessCard(keyless, etld) {
  const card = $("keyless-card");
  if (!keyless || (!keyless.doh && !keyless.crtsh && !keyless.asn)) {
    card.hidden = true;
    return;
  }
  card.hidden = false;
  const doh = keyless.doh || {};
  const crt = keyless.crtsh || {};
  const asn = keyless.asn || {};
  const rows = [
    ["eTLD+1 (PSL)", etld || "—"],
    ["DoH A / AAAA", doh.ips?.length ? doh.ips.slice(0, 3).join(", ") : doh.status || "—"],
    ["MX Records", doh.has_mx ? doh.mx_hosts.slice(0, 2).join(", ") : doh.status === "ok" ? "None" : doh.status || "—"],
    ["SPF / DMARC", doh.status === "ok" ? `${doh.has_spf ? doh.spf_policy : "no SPF"} · ${doh.has_dmarc ? doh.dmarc_policy : "no DMARC"}` : "—"],
    ["crt.sh Certs", crt.certificate_count !== undefined ? `${crt.certificate_count} (${crt.recent_cert_count || 0} in 7d)` : crt.status || "—"],
    ["Wildcard CT", crt.has_wildcard ? "Yes" : crt.status === "ok" ? "No" : "—"],
    ["ASN / BGP", asn.asn ? `${asn.asn} (${asn.prefix || ""})` : asn.status || "—"],
    ["ASN Holder", asn.holder || "—"],
  ];
  $("keyless-details").replaceChildren(...rows.map(([k, v]) => el("div", {}, el("dt", {}, k), el("dd", {}, String(v)))));
}

function renderSignalStrip(result) {
  const box = $("signal-tiles");
  if (!box) return;
  const sub = $("signal-subtitle");
  const badge = $("signal-state");
  const kind = result.kind || "url";
  const keyless = result.keyless_intel || {};
  const doh = keyless.doh || {};
  const asn = keyless.asn || {};
  const whois = result.whois || result.forensics?.whois || {};
  const sqliteHit = result.providers?.["Local IOC SQLite"]?.status;
  const snapHit = result.providers?.["Local IOC index"]?.status;
  const iocMatched = sqliteHit === "Match" || snapHit === "Match";

  let tiles;
  if (kind === "email") {
    const am = result.alignment_matrix || {};
    tiles = [
      ["emerald", "From Domain", am.from_domain || "—", am.reply_to_domain ? `Reply-To: ${am.reply_to_domain}` : "No Reply-To mismatch"],
      ["blue", "Auth Alignment", `${am.spf_aligned ? "SPF✓" : "SPF–"} ${am.dkim_aligned ? "DKIM✓" : "DKIM–"}`, am.dmarc_aligned ? "DMARC aligned" : "DMARC unverified"],
      ["cyan", "Hop Chain", `${(result.hop_chain || []).length} hop(s)`, `${(result.extracted_urls || []).length} link(s) extracted`],
      [(result.attachment_checks || []).some((c) => c.mismatch) ? "crimson" : "amber", "Attachments", `${(result.attachment_checks || []).length} file(s)`, "MIME & magic bytes"],
    ];
  } else if (kind === "html") {
    const df = result.dom_forensics || {};
    tiles = [
      ["emerald", "Forms", String(df.forms_inspected ?? 0), "Credential action check"],
      ["blue", "Hidden DOM", df.hidden_elements ? `${df.hidden_elements} found` : "None", "Zero-size / opacity lure"],
      ["cyan", "Obfuscated JS", df.obfuscated_scripts ? `${df.obfuscated_scripts} flag(s)` : "Clean", "Static inert analysis"],
      ["amber", "IOC Match", iocMatched ? "MATCH" : "No match", "Local threat feeds"],
    ];
  } else if (kind === "hash") {
    const art = result.artifact || {};
    tiles = [
      ["emerald", "Digest Type", art.detected_type || "Hash", art.algorithm || "Normalized"],
      [art.mismatch ? "crimson" : "blue", "Magic Bytes", art.mismatch ? "MISMATCH" : "Aligned", "Extension vs header"],
      [iocMatched ? "crimson" : "cyan", "Local IOC", sqliteHit || "Checked", "SQLite + Bloom cache"],
      ["amber", "Mode", result.scan_metadata?.mode || state.runtime, "Zero-execution check"],
    ];
  } else {
    const trusted = Boolean(result.scan_metadata?.whitelist_fast_path);
    const shortAge =
      whois.age_days !== undefined && whois.age_days !== null
        ? `${whois.age_days} d`
        : String(result.domain_age || "—").replace(/^(\d+)\s+days.*$/i, "$1 d");
    const dnsState = doh.ips?.length ? `${doh.ips.length} IP(s)` : trusted && (!doh.status || doh.status === "Offline") ? "Skipped" : doh.status || "Offline";
    const dnsSub = doh.status === "ok"
      ? `${doh.has_spf ? doh.spf_policy : "no SPF"} · ${doh.has_dmarc ? doh.dmarc_policy : "no DMARC"}`
      : trusted ? "Trusted root fast-path" : "DoH lookup";
    const asnState = asn.asn || (trusted && (!asn.status || asn.status === "Offline") ? "Skipped" : asn.status || "Offline");
    const asnSub = asn.prefix || (asn.holder ? String(asn.holder).slice(0, 26) : trusted ? "Trusted root fast-path" : "RIPEstat context");
    tiles = [
      ["emerald", "eTLD+1 / Scope", result.target?.etld_plus_one || result.target?.domain || "—", result.target?.scheme ? `${result.target.scheme.toUpperCase()} target` : "PSL normalized"],
      ["blue", "DNS / Mail Auth", dnsState, dnsSub],
      ["cyan", "ASN / BGP", asnState, asnSub],
      [iocMatched ? "crimson" : "amber", "IOC / RDAP Age", iocMatched ? "MATCH" : shortAge, iocMatched ? "Local feed hit" : whois.registrar || "4-tier lookup"],
    ];
  }

  if (sub) sub.textContent = `Latest ${kind.toUpperCase()} snapshot · ${result.case_id ? `Case ${result.case_id}` : "Local telemetry"}`;
  if (badge) badge.textContent = result.scan_metadata?.mode ? result.scan_metadata.mode.toUpperCase() : "LIVE";
  box.replaceChildren(
    ...tiles.map(([tone, k, v, meta]) => el("div", { class: `signal-tile ${tone}` }, el("dt", {}, k), el("dd", {}, String(v)), el("small", {}, String(meta)))),
  );
}

function renderEmailForensics(result) {
  const wrap = $("email-forensics");
  if (result.kind !== "email" || (!result.alignment_matrix && !result.hop_chain?.length && !result.attachment_checks?.length)) {
    wrap.hidden = true;
    return;
  }
  wrap.hidden = false;
  const am = result.alignment_matrix || {};
  $("alignment-grid").replaceChildren(
    ...[
      ["From Domain", am.from_domain || "—"],
      ["Reply-To", am.reply_to_domain || "—"],
      ["Return-Path", am.return_path_domain || "—"],
      ["Message-ID", am.message_id_domain || "—"],
      ["SPF / DKIM / DMARC", `${am.spf_aligned ? "SPF✓" : "SPF–"} ${am.dkim_aligned ? "DKIM✓" : "DKIM–"} ${am.dmarc_aligned ? "DMARC✓" : "DMARC–"}`],
    ].map(([k, v]) => el("div", {}, el("dt", {}, k), el("dd", {}, v))),
  );
  const hops = result.hop_chain || [];
  $("hop-wrap").hidden = !hops.length;
  $("hop-rows").replaceChildren(
    ...hops.map((h) => el("tr", {}, el("td", {}, String(h.index)), el("td", {}, h.from_host || "—"), el("td", {}, h.by_host || "—"), el("td", {}, h.ip || "—"), el("td", {}, h.delay_seconds === null || h.delay_seconds === undefined ? "—" : String(h.delay_seconds)))),
  );
  const checks = result.attachment_checks || [];
  $("attachment-checks-wrap").hidden = !checks.length;
  $("attachment-checks-list").replaceChildren(
    ...checks.map((c) => el("li", {}, el("span", {}, `${c.filename} (${c.detected_type})`), el("strong", {}, c.mismatch ? "MISMATCH" : "OK"))),
  );
}

async function refreshIocStatus() {
  if (state.runtime !== "live") return;
  try {
    const resp = await fetch(`${state.apiBase}/api/v1/ioc/status`);
    if (!resp.ok) return;
    const tel = await resp.json();
    if (tel.sync_in_progress) {
      $("ioc-last-sync").textContent = "Syncing…";
    } else {
      $("ioc-last-sync").textContent = tel.last_synced ? `Synced ${String(tel.last_synced).slice(0, 16).replace("T", " ")}Z` : "Not synced yet";
    }
    const totalIocs = (tel.total_iocs ?? 0) + (tel.total_cidrs ?? 0);
    if ($("top-ioc-pill")) $("top-ioc-pill").textContent = `IOCs ${totalIocs}`;
    $("ioc-stats").replaceChildren(
      ...[
        ["Active IOCs", String(tel.total_iocs ?? 0)],
        ["CIDR Netblocks", String(tel.total_cidrs ?? 0)],
        ["CISA KEV", String(tel.total_kev ?? 0)],
        ["Bloom Keys", String(tel.bloom_size ?? 0)],
      ].map(([k, v]) => el("div", {}, el("dt", {}, k), el("dd", {}, v))),
    );
    return tel;
  } catch {
    return null;
  }
}

function renderVtCard(result) {
  const vt =
    result.providers?.["VirusTotal · URL"]?.total_engines !== undefined
      ? result.providers["VirusTotal · URL"]
      : result.providers?.VirusTotal?.total_engines !== undefined
      ? result.providers.VirusTotal
      : result.engines?.virustotal_url?.total_engines !== undefined
      ? result.engines.virustotal_url
      : result.engines?.virustotal?.total_engines !== undefined
      ? result.engines.virustotal
      : null;

  const card = $("vt-card");
  if (!vt) { card.hidden = true; return; }
  card.hidden = false;
  const rawTotal = Number(vt.total_engines) || 0;
  const total = Math.max(1, rawTotal);
  $("vt-seg-mal").style.flexGrow = String(vt.malicious || 0);
  $("vt-seg-sus").style.flexGrow = String(vt.suspicious || 0);
  $("vt-seg-clean").style.flexGrow = rawTotal > 0 ? String(Math.max(0, rawTotal - (vt.malicious || 0) - (vt.suspicious || 0))) : "0";

  const link = $("vt-link");
  if (typeof vt.permalink === "string" && vt.permalink.startsWith("https://www.virustotal.com/gui/")) {
    link.href = vt.permalink;
    link.hidden = false;
  } else {
    link.hidden = true;
  }

  $("vt-subtitle").textContent = rawTotal > 0
    ? `Status: ${vt.status} · ${vt.malicious || 0} malicious / ${rawTotal} engines`
    : `Status: ${vt.status}`;
  const details = $("vt-details");
  details.replaceChildren(
    ...[
      ["Status", vt.status || "—"],
      ["Malicious", String(vt.malicious ?? "—")],
      ["Suspicious", String(vt.suspicious ?? "—")],
      ["Harmless", String(vt.harmless ?? "—")],
      ["Reputation", vt.reputation === null || vt.reputation === undefined ? "—" : String(vt.reputation)],
      ["Fresh (<30d)", vt.fresh === true ? "Yes" : vt.fresh === false ? "No" : "—"],
      ["Categories", Array.isArray(vt.categories) && vt.categories.length ? vt.categories.join(", ") : "—"],
      ["Last scan", vt.last_analysis_date ? String(vt.last_analysis_date).slice(0, 10) : "—"],
    ].map(([k, v]) => el("div", {}, el("dt", {}, k), el("dd", {}, v))),
  );
}

function renderWhoisCard(whois) {
  const card = $("whois-card");
  if (!whois) { card.hidden = true; return; }
  card.hidden = false;
  $("whois-source").textContent = whois.registration_source || whois.registration_status || "—";
  $("whois-subtitle").textContent = whois.queried_domain || "Registration metadata";
  const details = $("whois-details");
  const rows = [
    ["Registrar", whois.registrar || "Unknown"],
    ["IANA ID", whois.registrar_iana_id || "—"],
    ["Created", whois.creation_date || "Unknown"],
    ["Updated", whois.updated_date || "Unknown"],
    ["Expires", whois.expiry_date || "Unknown"],
    ["Age (days)", whois.domain_age_days === null || whois.domain_age_days === undefined ? "—" : String(whois.domain_age_days)],
    ["Lifespan (d)", whois.registration_lifespan_days === null || whois.registration_lifespan_days === undefined ? "—" : String(whois.registration_lifespan_days)],
    ["DNSSEC", whois.dnssec || "—"],
    ["Country / Org", [whois.registrant_country, whois.registrant_org].filter(Boolean).join(" · ") || "—"],
    ["Abuse", whois.abuse_contact || "—"],
    ["EPP Status", Array.isArray(whois.status) && whois.status.length ? whois.status.join(", ") : "—"],
    ["Nameservers", Array.isArray(whois.nameservers) && whois.nameservers.length ? whois.nameservers.slice(0, 4).join(", ") : "—"],
  ];
  details.replaceChildren(...rows.map(([k, v]) => el("div", {}, el("dt", {}, k), el("dd", {}, v))));
}

function renderFindings(result) {
  const list = $("findings");
  const filter = $("filter-evidence").value;
  const rows = (result?.evidence || []).filter((r) => {
    const pts = r.score_contribution ?? r.points ?? 0;
    if (filter === "scored") return pts > 0;
    if (filter === "context") return pts === 0;
    return true;
  });
  list.replaceChildren();
  $("evidence-total").textContent = `${(result?.evidence || []).length} findings`;
  $("evidence-tools").hidden = !(result?.evidence || []).length;
  $("evidence-empty").hidden = rows.length > 0;
  for (const row of rows) {
    const pts = row.score_contribution ?? row.points ?? 0;
    const body = el(
      "div",
      {},
      el("strong", {}, `[${row.rule_id}] ${row.label}`),
      el("div", { className: "detail" }, row.detail || row.matched_evidence || ""),
      row.matched_evidence && row.matched_evidence !== row.detail ? el("small", {}, `Evidence: ${row.matched_evidence}`) : null,
      row.false_positive_note ? el("small", {}, `Analyst note: ${row.false_positive_note}`) : null,
      el("small", {}, `Source: ${row.source || "engine"}${row.severity ? ` · ${row.severity}` : ""}`),
    );
    list.append(el("li", {}, body, el("span", { className: "points" }, pts > 0 ? `+${pts}` : "info")));
  }

  const actions = $("actions");
  actions.replaceChildren();
  for (const rec of result?.recommendations || []) {
    if (typeof rec === "string") {
      actions.append(el("li", {}, el("strong", {}, "ACTION"), rec));
    } else if (rec && typeof rec === "object") {
      actions.append(el("li", {}, el("strong", {}, rec.priority || "INFO"), `${rec.category || "Action"} — ${rec.action || ""}`));
    }
  }
  actions.hidden = !(result?.recommendations || []).length;

  const breakdown = $("breakdown");
  const scoreRows = $("score-rows");
  scoreRows.replaceChildren();
  const entries = Object.entries(result?.contributions || {});
  breakdown.hidden = !entries.length;
  for (const [cat, pts] of entries) {
    scoreRows.append(el("li", {}, el("span", {}, cat), el("strong", {}, `+${pts}`)));
  }
  $("score-cap").hidden = !result?.score_capped;
  if (result?.score_capped) {
    $("score-cap").textContent = `Family caps or max threshold applied (raw sum: ${result.uncapped_total}).`;
  }
}

function renderRules(result) {
  const picker = $("rule-picker");
  const sel = $("rule-select");
  const rules = result?.hunting_rules || (result?.target?.domain ? buildHuntingRules(result) : null);
  if (!rules || typeof rules !== "object") { picker.hidden = true; return; }
  const entries = Object.entries(rules).filter(([, v]) => typeof v === "string");
  if (!entries.length) { picker.hidden = true; return; }
  picker.hidden = false;
  sel.replaceChildren(...entries.map(([k]) => el("option", { value: k }, k.toUpperCase())));
  const sync = () => { $("rule-text").textContent = rules[sel.value] || ""; };
  sel.onchange = sync;
  sync();
}

function pushHistory(result) {
  const label =
    result.target?.defanged_url ||
    result.target?.hash ||
    result.domain ||
    result.kind;
  state.history.unshift({ label, verdict: result.verdict || result.kind, score: result.risk_score ?? "—", result });
  state.history = state.history.slice(0, 12);
  const log = $("session-log");
  log.replaceChildren(
    ...state.history.map((item) =>
      el(
        "li",
        {},
        el("div", {}, el("strong", {}, String(item.label)), el("small", {}, `${item.verdict} · score ${item.score}`)),
        el("span", { className: "pill" }, item.result.kind.toUpperCase()),
      ),
    ),
  );
  $("session-empty").hidden = state.history.length > 0;
  $("clear-session").disabled = !state.history.length;
  updateCommandCenterWidgets();
}

function updatePostureBar(score, verdict = "") {
  const bar = $("posture-segments");
  if (!bar) return;
  const cells = [...bar.querySelectorAll("i")];
  const healthy = Math.max(0, Math.min(10, Math.round((100 - score) / 10)));
  const isUnverified = verdict === "INCONCLUSIVE" && score < 25;
  const cls = score >= 70 ? "on-red" : score >= 25 || isUnverified ? "on-amber" : "on-green";
  cells.forEach((cell, idx) => {
    cell.className = idx < healthy ? cls : "";
  });
  if ($("posture-label")) {
    $("posture-label").textContent =
      score >= 70 ? "High exposure" :
      score >= 25 ? "Elevated risk" :
      verdict === "LOW_SIGNAL" ? "Low signal" :
      isUnverified ? "Unverified" :
      "Nominal posture";
  }
}

function showAlertToast(title, body, isInfo = false) {
  const toast = $("alert-toast");
  if (!toast) return;
  toast.classList.toggle("info", isInfo);
  $("toast-title").textContent = title;
  $("toast-body").textContent = body;
  toast.hidden = false;
}

function updateCommandCenterWidgets() {
  const hist = state.history;
  let clean = 0;
  let warn = 0;
  let crit = 0;
  for (const item of hist) {
    if (["MALICIOUS", "HIGH_CONFIDENCE_PHISHING", "LIKELY_PHISHING"].includes(item.verdict)) crit += 1;
    else if (["SUSPICIOUS", "LOW_SIGNAL"].includes(item.verdict) || (item.verdict === "INCONCLUSIVE" && (item.score > 0 || item.result?.dataset_model?.flagged))) warn += 1;
    else if (["CLEAN", "TRUSTED_ROOT"].includes(item.verdict)) clean += 1;
  }
  if ($("kpi-clean")) $("kpi-clean").textContent = String(clean);
  if ($("kpi-warn")) $("kpi-warn").textContent = String(warn);
  if ($("kpi-crit")) $("kpi-crit").textContent = String(crit);
  if ($("top-alert-count")) $("top-alert-count").textContent = String(warn + crit);
  if ($("nav-session-count")) $("nav-session-count").textContent = String(hist.length);
  if ($("flow-count")) $("flow-count").textContent = String(hist.length);

  // Update Threat Overview SVG sparkline (chronological oldest -> newest)
  const line = $("chart-line");
  const area = $("chart-area");
  if (line && area) {
    const scores = hist.map((h) => (typeof h.score === "number" ? h.score : 0)).reverse();
    if (!scores.length) {
      line.setAttribute("points", "0,84 280,84");
      area.setAttribute("d", "M0 84 L280 84 Z");
    } else {
      const pts = scores.length === 1 ? [scores[0], scores[0]] : scores;
      const step = 280 / (pts.length - 1);
      const coords = pts.map((v, i) => `${(i * step).toFixed(1)},${(84 - (Math.min(100, Math.max(0, v)) / 100) * 68).toFixed(1)}`);
      line.setAttribute("points", coords.join(" "));
      area.setAttribute("d", `M0 84 L${coords.join(" L")} L280 84 Z`);
    }
  }

  // Update Recent Flows route cards (AirlineSim KSFO <-> KLAX style)
  const flows = $("recent-flows");
  if (flows) {
    if (!hist.length) {
      flows.replaceChildren(el("li", { className: "flow-empty" }, "SRC ⇄ DST flows appear after scans."));
    } else {
      flows.replaceChildren(
        ...hist.slice(0, 4).map((item) => {
          const isCrit = ["MALICIOUS", "HIGH_CONFIDENCE_PHISHING", "LIKELY_PHISHING"].includes(item.verdict);
          const isWarn = ["SUSPICIOUS", "LOW_SIGNAL"].includes(item.verdict);
          const isSafe = ["CLEAN", "TRUSTED_ROOT"].includes(item.verdict);
          const tagCls = isCrit ? "status-tag crit" : isWarn || !isSafe ? "status-tag warn" : "status-tag";
          const tagText = isCrit ? "ALERT" : isWarn ? "REVIEW" : isSafe ? "SAFE" : "UNKNOWN";
          return el(
            "li",
            {},
            el(
              "div",
              { className: "flow-route" },
              el("strong", {}, `LOCAL ⇄ ${String(item.label).slice(0, 22)}`),
              el("small", {}, `${item.result.kind.toUpperCase()} · ${item.result.confidence ? `${item.result.confidence} conf` : `score ${item.score}`}`),
            ),
            el("span", { className: tagCls }, tagText),
          );
        }),
      );
    }
  }
}

function updateClocks() {
  const now = new Date();
  const topClock = $("top-utc-clock");
  if (topClock) {
    topClock.textContent = now.toISOString().slice(11, 16) + " UTC";
  }
  for (const item of document.querySelectorAll(".clock-item[data-tz]")) {
    try {
      const parts = new Intl.DateTimeFormat("en-GB", {
        timeZone: item.dataset.tz,
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      }).formatToParts(now);
      const get = (t) => Number(parts.find((p) => p.type === t)?.value || 0);
      const h = get("hour") % 12;
      const m = get("minute");
      const s = get("second");
      item.querySelector(".hand-hr")?.setAttribute("transform", `rotate(${(h * 30 + m * 0.5).toFixed(1)} 30 30)`);
      item.querySelector(".hand-min")?.setAttribute("transform", `rotate(${(m * 6 + s * 0.1).toFixed(1)} 30 30)`);
      item.querySelector(".hand-sec")?.setAttribute("transform", `rotate(${(s * 6).toFixed(1)} 30 30)`);
    } catch {}
  }
}

function setupCommandShell() {
  $("collapse-sidebar")?.addEventListener("click", () => {
    const collapsed = document.body.classList.toggle("sidebar-collapsed");
    $("collapse-sidebar").setAttribute("aria-expanded", String(!collapsed));
    $("collapse-sidebar").textContent = collapsed ? "»" : "«";
  });

  $("radar-toggle")?.addEventListener("click", () => {
    const isOn = document.body.dataset.radar === "on";
    const next = !isOn;
    document.body.dataset.radar = next ? "on" : "off";
    $("radar-toggle").classList.toggle("active", next);
    $("radar-toggle").setAttribute("aria-pressed", String(next));
  });

  $("toast-close")?.addEventListener("click", () => {
    $("alert-toast").hidden = true;
  });

  // Active sidebar anchor highlight on click
  const navLinks = [...document.querySelectorAll(".nav-link")];
  for (const link of navLinks) {
    link.addEventListener("click", () => {
      for (const l of navLinks) l.classList.toggle("selected", l === link);
    });
  }

  updateClocks();
  setInterval(updateClocks, 1000);
}

function verdictLabel(raw) {
  const map = {
    HIGH_CONFIDENCE_PHISHING: "HIGH PHISHING",
    LIKELY_PHISHING: "LIKELY PHISH",
    LOW_RISK: "LOW RISK",
    LOW_SIGNAL: "LOW SIGNAL",
    TRUSTED_ROOT: "TRUSTED",
  };
  return map[raw] || raw || "DONE";
}

function renderResult(result) {
  state.current = result;
  $("bulk-card").hidden = result.kind !== "bulk";
  const riskCard = document.querySelector(".risk-card");
  if (result.kind === "whois") {
    riskCard.dataset.tone = result.whois?.is_newly_registered ? "warning" : "neutral";
    $("verdict").textContent = result.whois?.registration_status?.toUpperCase() || "WHOIS";
    $("verdict").title = result.whois?.registration_status || "WHOIS";
    $("risk-score").textContent = result.whois?.domain_age_days ?? "—";
    $("ring-fill").setAttribute("stroke-dasharray", result.whois?.is_newly_registered ? "40 100" : "100 100");
    $("risk-reason").textContent = `${result.domain} · ${result.domain_age}`;
  } else if (result.kind === "bulk") {
    riskCard.dataset.tone = "neutral";
    $("verdict").textContent = `${result.count} SCANNED`;
    $("verdict").title = `${result.count} SCANNED`;
    $("risk-score").textContent = String(result.count);
    $("ring-fill").setAttribute("stroke-dasharray", "100 100");
    $("risk-reason").textContent = "Bulk triage completed. Review each row below.";
    $("bulk-count").textContent = `${result.count} items`;
    $("bulk-rows").replaceChildren(
      ...result.results.map((row) =>
        el(
          "tr",
          {},
          el("td", {}, String(row.position)),
          el("td", {}, row.indicator || row.domain || row.detail || "—"),
          el("td", {}, row.verdict || "—"),
          el("td", {}, row.risk_score !== undefined ? String(row.risk_score) : "—"),
          el("td", {}, row.domain_age || "—"),
        ),
      ),
    );
  } else {
    const score = result.risk_score ?? 0;
    riskCard.dataset.tone = toneFor(result.verdict);
    $("verdict").textContent = verdictLabel(result.verdict);
    $("verdict").title = result.verdict || "";
    $("risk-score").textContent = String(score);
    const conf = $("confidence-pill");
    if (result.confidence) {
      conf.textContent = `${result.confidence} conf · v${result.schema_version || "2.0"}`;
      conf.hidden = false;
    } else {
      conf.hidden = true;
    }
    $("ring-fill").setAttribute("stroke-dasharray", `${score} 100`);
    $("risk-reason").textContent = result.executive_summary || result.reputation_coverage?.detail || "";
  }
  $("case-id").textContent = (result.case_id || "—").slice(0, 18);
  const ageLabelEl = $("stat-age-label");
  if (result.kind === "email") {
    if (ageLabelEl) ageLabelEl.textContent = "EMAIL SCOPE";
    const scope = result.analysis_scope || "";
    $("stat-age").textContent = /body-only/i.test(scope) ? "Body-only" : /full/i.test(scope) ? "Full headers" : "Headers";
    $("stat-age-sub").textContent = `${(result.extracted_urls || []).length} link(s) · ${(result.attachments || []).length} file(s)`;
  } else if (result.kind === "html") {
    if (ageLabelEl) ageLabelEl.textContent = "HTML MODE";
    $("stat-age").textContent = `${result.dom_forensics?.forms_inspected ?? 0} form(s)`;
    $("stat-age-sub").textContent = "Inert DOM scan";
  } else if (result.kind === "hash") {
    if (ageLabelEl) ageLabelEl.textContent = "FILE DIGEST";
    $("stat-age").textContent = result.artifact?.detected_type || "Digest";
    $("stat-age-sub").textContent = result.artifact?.mismatch ? "MAGIC MISMATCH" : "Local IOC + API";
  } else {
    if (ageLabelEl) ageLabelEl.textContent = "DOMAIN AGE";
    $("stat-age").textContent = result.domain_age || "—";
    $("stat-age-sub").textContent = result.registrar || result.kind.toUpperCase();
  }
  const vtHit = result.providers?.["VirusTotal · URL"] || result.providers?.VirusTotal;
  const mlScore = result.dataset_model?.score;
  if ($("stat-vt")) {
    $("stat-vt").textContent = vtHit?.malicious !== undefined ? `${vtHit.malicious}/${vtHit.total_engines} VT` : mlScore !== undefined ? `ML ${(mlScore * 100).toFixed(0)}%` : "—";
  }
  if ($("stat-vt-sub")) {
    $("stat-vt-sub").textContent = mlScore !== undefined ? `Kaggle: ${result.dataset_model.flagged ? "flagged" : "benign"} (${(mlScore * 100).toFixed(1)}%)` : vtHit?.status || "Local checks";
  }
  $("duration").textContent = result.scan_metadata?.scan_duration_ms !== undefined ? `${result.scan_metadata.scan_duration_ms} ms` : "—";
  $("scan-mode").textContent = result.scan_metadata?.mode || state.runtime;

  renderKeylessCard(result.keyless_intel, result.target?.etld_plus_one);
  renderSignalStrip(result);
  renderVtCard(result);
  renderWhoisCard(result.whois || result.forensics?.whois);
  renderFindings(result);
  renderEmailForensics(result);
  renderRules(result);
  if ($("nav-evidence-count")) $("nav-evidence-count").textContent = String((result.evidence || []).length);
  if (typeof result.risk_score === "number") {
    updatePostureBar(result.risk_score, result.verdict);
    if (["MALICIOUS", "HIGH_CONFIDENCE_PHISHING", "LIKELY_PHISHING"].includes(result.verdict)) {
      showAlertToast("Critical threat detected", `${verdictLabel(result.verdict)} (${result.risk_score}/100) — review evidence immediately.`);
    } else if (result.verdict === "SUSPICIOUS") {
      showAlertToast("Analyst review recommended", `${verdictLabel(result.verdict)} (${result.risk_score}/100) — verify sender or destination.`, true);
    }
  }

  $("download-case").disabled = false;
  $("download-siem").disabled = !result.siem_event;
  $("download-pdf").disabled = result.kind !== "email";
  $("download-pdf").textContent = state.runtime === "live" ? "Export PDF" : "Print / Save PDF";
  pushHistory(result);
}

async function runBulkBrowser(lines, offline) {
  const started = performance.now();
  const out = [];
  for (let i = 0; i < lines.length; i += 3) {
    const chunk = lines.slice(i, i + 3);
    const partial = await Promise.all(
      chunk.map(async (item, offset) => {
        try {
          const r = await investigateUrlBrowser(item, { ...state.data, offline });
          return { position: i + offset + 1, indicator: r.target.defanged_url, domain: r.target.domain, verdict: r.verdict, risk_score: r.risk_score, domain_age: r.domain_age };
        } catch (err) {
          return { position: i + offset + 1, indicator: item, verdict: "BLOCKED", detail: err.message };
        }
      }),
    );
    out.push(...partial);
  }
  return { kind: "bulk", case_id: crypto.randomUUID(), timestamp: new Date().toISOString(), count: out.length, results: out, scan_metadata: { mode: offline ? "browser-offline" : "browser-rdap", scan_duration_ms: Math.round(performance.now() - started) } };
}

function wireForms() {
  $("form-url").addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("");
    const url = $("url-input").value.trim();
    const offline = $("url-offline").checked;
    setStatus("url", "Scanning…");
    try {
      const result = state.runtime === "live"
        ? await apiPost("/api/v1/scan", { url, offline })
        : await investigateUrlBrowser(url, { ...state.data, offline });
      renderResult(result);
      setStatus("url", "Done");
    } catch (err) { showError(err.message); setStatus("url", ""); }
  });

  $("form-email").addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("");
    const raw_email = $("email-input").value;
    const enrich_links = $("email-enrich").checked && state.runtime === "live";
    state.lastEmail = raw_email;
    setStatus("email", "Analyzing…");
    try {
      const result = state.runtime === "live"
        ? await apiPost("/api/v1/email-scan", { raw_email, enrich_links })
        : analyzeEmailLocal(raw_email, { confusables: state.data.confusables });
      renderResult(result);
      setStatus("email", "Done");
    } catch (err) { showError(err.message); setStatus("email", ""); }
  });

  $("email-file").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 50000) { showError("EML file exceeds 50 KB limit."); e.target.value = ""; return; }
    $("email-input").value = await file.text();
  });

  $("form-html").addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("");
    const html = $("html-input").value;
    const url = $("html-context").value.trim() || null;
    setStatus("html", "Inspecting…");
    try {
      const result = state.runtime === "live"
        ? await apiPost("/api/v1/html-scan", { html, url })
        : analyzeHtmlLocal(html, url);
      renderResult(result);
      setStatus("html", "Done");
    } catch (err) { showError(err.message); setStatus("html", ""); }
  });

  $("form-hash").addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("");
    const hash = $("hash-input").value.trim().toLowerCase();
    if (!validateHash(hash)) { showError("Enter a valid MD5, SHA-1, or SHA-256 hex digest."); return; }
    setStatus("hash", "Checking…");
    try {
      if (state.runtime === "live") {
        renderResult(await apiPost("/api/v1/hash-lookup", { hash }));
      } else {
        renderResult({
          kind: "hash",
          case_id: crypto.randomUUID(),
          risk_score: 0,
          verdict: "INCONCLUSIVE",
          target: { hash },
          executive_summary: "Static GitHub Pages cannot query VirusTotal Files directly. Open the VT link or connect a live Python backend.",
          providers: { VirusTotal: { status: "Requires Python backend", total_engines: 0, malicious: 0, suspicious: 0, permalink: `https://www.virustotal.com/gui/file/${hash}` } },
          evidence: [],
          recommendations: [{ priority: "INFO", category: "Live lookup", action: "Start local Python or GitHub Codespaces for MalShare + VirusTotal file reports." }],
          scan_metadata: { mode: "browser-offline", scan_duration_ms: 0 },
        });
      }
      setStatus("hash", "Done");
    } catch (err) { showError(err.message); setStatus("hash", ""); }
  });

  $("form-bulk").addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("");
    const urls = $("bulk-input").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean).slice(0, 8);
    if (!urls.length) { showError("Enter at least one indicator."); return; }
    const offline = $("bulk-offline").checked;
    setStatus("bulk", `Scanning ${urls.length}…`);
    try {
      const result = state.runtime === "live"
        ? await apiPost("/api/v1/bulk-scan", { urls, offline })
        : await runBulkBrowser(urls, offline);
      renderResult(result);
      setStatus("bulk", "Done");
    } catch (err) { showError(err.message); setStatus("bulk", ""); }
  });

  $("form-whois").addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("");
    const target = $("whois-input").value.trim();
    setStatus("whois", "Querying RDAP / WHOIS…");
    try {
      if (state.runtime === "live") {
        renderResult(await apiPost("/api/v1/whois", { target }));
      } else {
        const host = target.replace(/^hxxps?:\/\//i, "https://").replace(/^https?:\/\//i, "").split(/[/?#]/)[0];
        const whois = await lookupRdapBrowser(host);
        renderResult({
          kind: "whois",
          case_id: crypto.randomUUID(),
          domain: whois.queried_domain || host,
          domain_age: whois.domain_age_days !== null ? `${whois.domain_age_days} days (${whois.creation_date})` : whois.creation_date,
          whois,
          providers: { "RDAP (rdap.org)": { status: whois.registration_status === "confirmed" ? "Confirmed" : whois.lookup_chain[0]?.status || "Unavailable" } },
          scan_metadata: { mode: "browser-rdap", scan_duration_ms: 0 },
        });
      }
      setStatus("whois", "Done");
    } catch (err) { showError(err.message); setStatus("whois", ""); }
  });
}

function wireControls() {
  $("sample").addEventListener("click", () => {
    if (state.mode === "url") $("url-input").value = SAMPLES.url;
    else if (state.mode === "email") $("email-input").value = SAMPLES.email;
    else if (state.mode === "html") { $("html-context").value = "https://portal.example/login"; $("html-input").value = SAMPLES.html; }
    else if (state.mode === "hash") $("hash-input").value = SAMPLES.hash;
    else if (state.mode === "bulk") $("bulk-input").value = SAMPLES.bulk;
    else if (state.mode === "whois") $("whois-input").value = SAMPLES.whois;
  });

  $("filter-evidence").addEventListener("change", () => { if (state.current) renderFindings(state.current); });
  $("download-case").addEventListener("click", () => {
    if (state.current) downloadFile(`phishmatrix-${state.current.case_id || "case"}.json`, JSON.stringify(state.current, null, 2));
  });
  $("download-siem").addEventListener("click", () => {
    if (state.current?.siem_event) downloadFile(`phishmatrix-siem-${state.current.case_id}.json`, JSON.stringify(state.current.siem_event, null, 2));
  });
  $("download-pdf").addEventListener("click", async () => {
    if (!state.current || state.current.kind !== "email") return;
    if (state.runtime !== "live") { window.print(); return; }
    try {
      const data = await apiPost("/api/v1/email-scan", { raw_email: state.lastEmail || $("email-input").value, include_pdf: true });
      const bytes = Uint8Array.from(atob(data.report_pdf), (c) => c.charCodeAt(0));
      downloadFile(`phishmatrix-email-${data.case_id}.pdf`, bytes, "application/pdf");
    } catch (err) { showError(err.message); }
  });
  $("copy-rule").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("rule-text").textContent || "");
    $("copy-rule").textContent = "Copied";
    setTimeout(() => { $("copy-rule").textContent = "Copy rule"; }, 1200);
  });
  $("toggle-rules").addEventListener("click", async () => {
    const cat = $("catalogue");
    const open = cat.hidden;
    cat.hidden = !open;
    $("toggle-rules").setAttribute("aria-expanded", String(open));
    if (open && !cat.childElementCount && state.runtime === "live") {
      try {
        const resp = await fetch(`${state.apiBase}/api/v1/rules`);
        const json = await resp.json();
        cat.replaceChildren(...json.rules.slice(0, 60).map((r) => el("p", {}, el("code", {}, r.rule_id), r.label)));
      } catch {}
    }
  });
  $("clear-session").addEventListener("click", () => {
    state.history = [];
    $("session-log").replaceChildren();
    $("session-empty").hidden = false;
    $("clear-session").disabled = true;
    if ($("nav-evidence-count")) $("nav-evidence-count").textContent = "0";
    if ($("alert-toast")) $("alert-toast").hidden = true;
    updateCommandCenterWidgets();
  });

  $("sync-feeds-btn").addEventListener("click", async () => {
    if (state.runtime !== "live") return;
    $("sync-feeds-btn").disabled = true;
    $("ioc-last-sync").textContent = "Syncing…";
    try {
      await apiPost("/api/v1/ioc/sync", { background: true });
      for (let i = 0; i < 36; i += 1) {
        await new Promise((r) => setTimeout(r, 2500));
        const tel = await refreshIocStatus();
        if (tel && !tel.sync_in_progress) break;
      }
      await refreshIocStatus();
    } catch (err) {
      showError(err.message);
      await refreshIocStatus();
    } finally {
      $("sync-feeds-btn").disabled = false;
    }
  });

  $("artifact-file").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 1024 * 1024) {
      showError("Artifact exceeds 1 MiB limit.");
      e.target.value = "";
      return;
    }
    setStatus("artifact", "Inspecting magic bytes…");
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      let bin = "";
      for (let i = 0; i < buf.length; i += 1) bin += String.fromCharCode(buf[i]);
      const content_base64 = btoa(bin);
      if (state.runtime === "live") {
        const res = await apiPost("/api/v1/artifact-scan", { filename: file.name, declared_mime: file.type || "", content_base64 });
        $("hash-input").value = res.artifact?.sha256 || "";
        renderResult(res);
      } else {
        const digest = await crypto.subtle.digest("SHA-256", buf);
        const hex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
        $("hash-input").value = hex;
        showError("Computed SHA-256 locally. Connect live Python backend for magic-byte & SQLite IOC checks.");
      }
      setStatus("artifact", "Done");
    } catch (err) {
      showError(err.message);
      setStatus("artifact", "");
    }
  });
}

setupTabs();
setupDialog();
setupCommandShell();
wireForms();
wireControls();
detectRuntime();
