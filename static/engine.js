/**
 * PhishMatrix 8.0 · Client-side browser detection engine (Static GitHub Pages mode).
 * Runs offline lexical/ML/email/HTML triage plus CORS-allowed RDAP WHOIS via rdap.org.
 * Never executes untrusted HTML or sends secret API keys from the browser.
 */

export const VERSION = "8.0.0";

const MULTI_PART_SUFFIXES = new Set([
  "co.in", "gov.in", "ac.in", "org.in", "net.in", "nic.in", "res.in",
  "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
  "co.jp", "com.br", "co.nz", "co.za", "com.sg", "com.mx", "co.kr",
]);

const EMAIL_BRANDS = {
  microsoft: ["microsoft.com", "microsoftonline.com", "office.com", "live.com"],
  google: ["google.com", "google.co.in"],
  paypal: ["paypal.com"],
  apple: ["apple.com", "icloud.com"],
  amazon: ["amazon.com", "amazon.in", "amazon.co.uk"],
  netflix: ["netflix.com"],
  github: ["github.com"],
  sbi: ["sbi.co.in", "onlinesbi.sbi", "sbicard.com"],
  hdfc: ["hdfcbank.com", "hdfc.com"],
  icici: ["icicibank.com"],
  paytm: ["paytm.com"],
  phonepe: ["phonepe.com"],
  indiapost: ["indiapost.gov.in"],
  parivahan: ["parivahan.gov.in"],
};

const URL_BRANDS = {
  ...EMAIL_BRANDS,
  facebook: ["facebook.com", "meta.com"],
  instagram: ["instagram.com"],
  whatsapp: ["whatsapp.com"],
  linkedin: ["linkedin.com"],
  dropbox: ["dropbox.com"],
  docusign: ["docusign.com", "docusign.net"],
  adobe: ["adobe.com"],
  zoom: ["zoom.us"],
  chase: ["chase.com"],
  wellsfargo: ["wellsfargo.com"],
  bankofamerica: ["bankofamerica.com"],
  citibank: ["citi.com", "citibank.com"],
  coinbase: ["coinbase.com"],
  binance: ["binance.com"],
  metamask: ["metamask.io"],
  telegram: ["telegram.org", "t.me"],
  discord: ["discord.com"],
  steam: ["steampowered.com", "steamcommunity.com"],
  dhl: ["dhl.com"],
  fedex: ["fedex.com"],
  ups: ["ups.com"],
  usps: ["usps.com"],
  axisbank: ["axisbank.com"],
  kotak: ["kotak.com"],
  pnbindia: ["pnbindia.in"],
  bankofbaroda: ["bankofbaroda.in"],
  irctc: ["irctc.co.in"],
  incometax: ["incometax.gov.in"],
  uidai: ["uidai.gov.in"],
  digilocker: ["digilocker.gov.in"],
  epfindia: ["epfindia.gov.in"],
  flipkart: ["flipkart.com"],
  zomato: ["zomato.com"],
  swiggy: ["swiggy.com"],
  airtel: ["airtel.in"],
  jio: ["jio.com"],
};

const TRUSTED_ROOTS = new Set([
  "apple.com", "amazon.com", "archive.org", "atlassian.com", "cloudflare.com",
  "debian.org", "docker.com", "facebook.com", "github.com", "gitlab.com",
  "google.com", "linkedin.com", "microsoft.com", "mozilla.org", "netflix.com",
  "openai.com", "owasp.org", "paypal.com", "stackoverflow.com", "ubuntu.com",
  "virustotal.com", "wikipedia.org", "youtube.com", "sbi.co.in", "onlinesbi.sbi",
  "hdfcbank.com", "icicibank.com", "axisbank.com", "kotak.com", "paytm.com",
  "phonepe.com", "irctc.co.in", "incometax.gov.in", "uidai.gov.in", "digilocker.gov.in",
  "indiapost.gov.in", "parivahan.gov.in", "flipkart.com", "zomato.com", "swiggy.com",
]);

const ABUSED_SUFFIXES = new Set([
  "top", "xyz", "buzz", "icu", "click", "link", "zip", "tk", "ml", "ga", "cf",
  "gq", "cfd", "sbs", "rest", "quest", "cam", "monster", "loan", "support", "help", "mov", "bar",
]);
const HOSTING = ["github.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "web.app"];
const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "ow.ly", "lnkd.in"]);
const DYNAMIC_DNS = ["duckdns.org", "ngrok-free.app", "ngrok.io", "trycloudflare.com", "serveo.net", "no-ip.com", "hopto.org", "zapto.org", "ddns.net"];
const RISKY_PAYLOAD_EXTS = [".apk", ".exe", ".scr", ".msi", ".bat", ".ps1", ".hta", ".vbs", ".iso", ".dmg"];
const LURES_RE = /\b(?:login|sign(?:[ -]?in)?|verify|kyc|account|unlock|update|reward|payment|e[ -]?challan|refund|password|wallet|otp)\b/i;
const REDIRECT_KEYS = new Set(["redirect", "redirect_uri", "return", "returnurl", "next", "continue", "return_to"]);
const FREE_MAIL = new Set(["gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "proton.me"]);
const INVISIBLE_RE = /[\u200b\u200c\u200d\u00ad\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\ufeff]/g;
const HASH_RE = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i;

const RULES = {
  NRD_24H: ["New domain · under 24 hours", "registration", 40, "T1583.001"],
  NRD_30D: ["New domain · up to 30 days", "registration", 35, "T1583.001"],
  WHOIS_HOLD_STATUS: ["Domain registration carries a hold status", "registration", 25, "T1583.001"],
  WHOIS_SHORT_LIFESPAN: ["Newly registered domain with a short lifespan", "registration", 10, null],
  BRAND_CONFUSABLE: ["Visually confusable brand domain", "lexical", 28, "T1566.002"],
  BRAND_LOOKALIKE: ["Brand lookalike domain", "lexical", 22, "T1566.002"],
  BRAND_LURE: ["Brand name with a credential lure", "lexical", 20, "T1566.002"],
  PUNYCODE_LABEL: ["Internationalized domain label", "lexical", 0, null],
  RISKY_SUFFIX: ["Frequently abused domain suffix", "lexical", 8, null],
  HOSTED_TENANT: ["Shared hosting tenant", "lexical", 0, null],
  URL_BRAND_SUBDOMAIN: ["Brand name in an unrelated subdomain", "lexical", 28, "T1566.002"],
  URL_IP_LOGIN: ["Numeric address with a sign-in path", "lexical", 25, "T1566.002"],
  URL_OFFSITE_REDIRECT: ["Sign-in URL carries an off-site redirect destination", "lexical", 8, null],
  URL_SHARED_TENANT_LURE: ["Shared-hosting tenant name combines a brand and sign-in lure", "lexical", 26, "T1566.002"],
  URL_SHORTENER: ["URL shortener hides the final destination", "lexical", 8, null],
  URL_DYNAMIC_DNS: ["Dynamic DNS or ephemeral tunnel hostname", "lexical", 18, "T1583.001"],
  URL_RISKY_PAYLOAD: ["URL links directly to a risky executable or package", "lexical", 20, "T1204.002"],
  URL_HIGH_ENTROPY_SUBDOMAIN: ["High-entropy subdomain paired with a credential lure", "lexical", 14, "T1566.002"],
  URL_EMBEDDED_URL_LURE: ["Path embeds an external URL with a lure", "lexical", 16, "T1566.002"],
  HTML_CROSS_ORIGIN_FORM: ["Credential form posts to a different domain", "artifact", 45, "T1056"],
  HTML_CLIPBOARD_EXEC: ["Verification prompt copies a shell command", "artifact", 55, "T1204.004"],
  HTML_LINK_MISMATCH: ["Displayed domain differs from link destination", "artifact", 28, "T1566.002"],
  HTML_WEBHOOK_FORM: ["Credential form posts to a messaging endpoint", "artifact", 55, "T1056"],
  HTML_INSECURE_PASSWORD: ["Password submitted over HTTP", "artifact", 25, null],
  HTML_PASSWORD_MAILTO: ["Credential form targets an email client", "artifact", 35, "T1056"],
  HTML_OTP_CROSS_ORIGIN: ["One-time code form posts to a different site", "artifact", 30, "T1056"],
};

const CAPS = {
  registration: 50,
  lexical: 30,
  artifact: 75,
  url_reputation: 75,
  domain_reputation: 40,
  infrastructure: 15,
  historical: 30,
  file_reputation: 70,
  email: 48,
  attachment: 34,
};

const EMAIL_CAPS = {
  correlation: 18,
  spoof: 45,
  identity: 25,
  routing: 16,
  auth: 10,
  email: 70,
  artifact: 55,
  attachment: 55,
  payment: 35,
  pressure: 28,
  mandate: 9,
  link_structure: 18,
  unicode_context: 0,
  obfuscation: 15,
};

const confusableCache = new WeakMap();

function getConfusableMap(raw) {
  if (!raw || typeof raw !== "object") return new Map();
  if (confusableCache.has(raw)) return confusableCache.get(raw);
  const map = new Map();
  for (const [srcHex, dstHex] of Object.entries(raw)) {
    const src = Number.parseInt(srcHex, 16);
    if (!Number.isFinite(src)) continue;
    const dst = String(dstHex)
      .split(/\s+/)
      .filter(Boolean)
      .map((cp) => String.fromCodePoint(Number.parseInt(cp, 16)))
      .join("");
    map.set(src, dst);
  }
  confusableCache.set(raw, map);
  return map;
}

export async function loadData(baseUrl = "./data") {
  const [modelRes, confRes] = await Promise.all([
    fetch(`${baseUrl}/url_model.json`),
    fetch(`${baseUrl}/confusables-18.json`),
  ]);
  const model = modelRes.ok ? await modelRes.json() : null;
  const confusables = confRes.ok ? await confRes.json() : null;
  return { model, confusables };
}

export function validateHash(value) {
  return HASH_RE.test(String(value || "").trim());
}

export function registrableDomain(hostname) {
  const clean = String(hostname || "").toLowerCase().replace(/\.+$/, "");
  if (!clean || /^(\d+\.){3}\d+$/.test(clean) || clean.includes(":")) return clean;
  const parts = clean.split(".");
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join(".");
  if (MULTI_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

function defangIoc(url, host, ip = null) {
  return {
    defanged_url: String(url).replace(/^https:\/\//i, "hxxps://").replace(/^http:\/\//i, "hxxp://").replaceAll(".", "[.]"),
    defanged_domain: String(host).replaceAll(".", "[.]"),
    defanged_ip: ip ? String(ip).replaceAll(".", "[.]") : "N/A",
  };
}

function isPrivateIp(host) {
  if (/^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host) || /^169\.254\./.test(host) || /^0\./.test(host)) {
    return true;
  }
  const m172 = host.match(/^172\.(\d+)\./);
  if (m172 && Number(m172[1]) >= 16 && Number(m172[1]) <= 31) return true;
  const v6 = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (v6 === "::1" || v6 === "::" || v6.startsWith("fe80:") || v6.startsWith("fc") || v6.startsWith("fd") || v6.startsWith("::ffff:127.")) {
    return true;
  }
  return false;
}

export function normalizeTargetBrowser(rawInput) {
  const raw = String(rawInput || "").trim();
  if (!raw || raw.length > 2048) throw new Error("Enter a URL, domain or IP up to 2,048 characters.");
  if (/(?:<\s*\/?\s*(?:script|iframe|svg|img)\b|javascript\s*:|data\s*:|file\s*:|ftp\s*:)/i.test(raw)) {
    throw new Error("Blocked unsafe URL scheme or markup.");
  }
  if (/[\x00-\x1f\x7f\\]/.test(raw) || /\s/.test(raw)) {
    throw new Error("Unsafe characters in indicator.");
  }
  const cleaned = raw.replaceAll("[.]", ".").replace(/^hxxp(s?):\/\//i, "http$1://");
  const candidate = cleaned.includes("://") ? cleaned : `https://${cleaned}`;
  const parsed = new URL(candidate);
  if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("Only HTTP/HTTPS indicators are supported.");
  if (parsed.username || parsed.password) throw new Error("Ambiguous URL authority blocked.");
  const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (!host) throw new Error("A hostname is required.");
  if (isPrivateIp(host) || host.endsWith(".local") || host.endsWith(".localhost") || host.endsWith(".internal") || host === "localhost") {
    throw new Error("Non-public or local targets are blocked.");
  }
  const isIp = /^(\d+\.){3}\d+$/.test(host) || host.includes(":");
  if (!isIp && !host.includes(".")) throw new Error("Invalid hostname.");
  const url = `${parsed.protocol}//${parsed.host}${parsed.pathname || "/"}${parsed.search}`;
  return {
    original_input: raw,
    url,
    domain: host,
    path: parsed.pathname || "/",
    query: parsed.search ? parsed.search.slice(1) : "",
    has_fragment: Boolean(parsed.hash),
    resolved_ip: isIp ? host : null,
    is_ip: isIp,
  };
}

function decodePunycode(input) {
  const base = 36;
  const tMin = 1;
  const tMax = 26;
  const skew = 38;
  const damp = 700;
  const initialBias = 72;
  let n = 128;
  let i = 0;
  let bias = initialBias;
  const output = [];
  let basic = input.lastIndexOf("-");
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j += 1) {
    output.push(input.charCodeAt(j));
  }
  const adapt = (delta, numPoints, firstTime) => {
    let d = firstTime ? Math.floor(delta / damp) : delta >> 1;
    d += Math.floor(d / numPoints);
    let k = 0;
    while (d > (((base - tMin) * tMax) >> 1)) {
      d = Math.floor(d / (base - tMin));
      k += base;
    }
    return Math.floor(k + (((base - tMin + 1) * d) / (d + skew)));
  };
  for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length;) {
    const oldi = i;
    for (let w = 1, k = base; ; k += base) {
      if (idx >= input.length) return input;
      const code = input.charCodeAt(idx++);
      const digit = code - 48 < 10 ? code - 22 : code - 65 < 26 ? code - 65 : code - 97 < 26 ? code - 97 : base;
      if (digit >= base) return input;
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }
    const outLen = output.length + 1;
    bias = adapt(i - oldi, outLen, oldi === 0);
    n += Math.floor(i / outLen);
    i %= outLen;
    output.splice(i++, 0, n);
  }
  return String.fromCodePoint(...output);
}

function decodeIdnaLabel(label) {
  const lower = String(label || "").toLowerCase();
  if (!lower.startsWith("xn--")) return lower;
  try {
    return decodePunycode(lower.slice(4));
  } catch {
    return lower;
  }
}

function skeleton(text, confMap) {
  const lowered = String(text || "").replace(INVISIBLE_RE, "").toLowerCase().normalize("NFD");
  let out = "";
  for (const ch of lowered) {
    const cp = ch.codePointAt(0);
    if (confMap.has(cp)) {
      out += confMap.get(cp);
    } else if (cp < 0x300 || cp > 0x36f) {
      out += ch;
    }
  }
  return out
    .replaceAll("а", "a").replaceAll("е", "e").replaceAll("о", "o").replaceAll("р", "p")
    .replaceAll("с", "c").replaceAll("х", "x").replaceAll("і", "i").replaceAll("ѕ", "s")
    .replaceAll("ӏ", "l").replaceAll("ο", "o").replaceAll("α", "a").toLowerCase();
}

function oneEditAway(a, b) {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  if (a.length === b.length) {
    const diffs = [];
    for (let i = 0; i < a.length; i += 1) {
      if (a[i] !== b[i]) diffs.push(i);
    }
    return diffs.length === 1 || (diffs.length === 2 && diffs[1] === diffs[0] + 1 && a[diffs[0]] === b[diffs[1]] && a[diffs[1]] === b[diffs[0]]);
  }
  const [short, long] = a.length < b.length ? [a, b] : [b, a];
  let idx = 0;
  while (idx < short.length && short[idx] === long[idx]) idx += 1;
  return short.slice(idx) === long.slice(idx + 1);
}

function shannonEntropy(text) {
  if (!text) return 0;
  const counts = new Map();
  for (const ch of text) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / text.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function makeFinding(ruleId, source, detail) {
  const [label, category, points, mitre] = RULES[ruleId];
  return { rule_id: ruleId, label, category, points, source, detail, mitre };
}

function assessFindings(findings, { coverageSufficient = false, trustedRoot = false } = {}) {
  const seen = new Map();
  for (const item of findings) {
    const key = `${item.rule_id}|${item.source}`;
    if (!seen.has(key)) seen.set(key, item);
  }
  const evidence = [...seen.values()].sort((a, b) => b.points - a.points);
  const totals = {};
  const ruleIds = new Set(evidence.map((e) => e.rule_id));
  for (const id of [...ruleIds].sort()) {
    const [, category, points] = RULES[id];
    totals[category] = Math.min(CAPS[category] ?? 100, (totals[category] || 0) + points);
  }
  for (const k of Object.keys(totals)) {
    if (!totals[k]) delete totals[k];
  }
  const strong = ruleIds.has("TI_URL_EXACT") || ruleIds.has("TI_HASH_VT_CONFIRMED");
  const contributed = Object.values(totals).reduce((a, b) => a + b, 0);
  const score = Math.min(strong ? 100 : 69, contributed);
  const verdict =
    score >= 70 ? "MALICIOUS" :
    score >= 25 ? "SUSPICIOUS" :
    !coverageSufficient && !(trustedRoot && score === 0) ? "INCONCLUSIVE" :
    score > 0 ? "LOW_SIGNAL" :
    trustedRoot ? "TRUSTED_ROOT" : "CLEAN";
  const uncapped = evidence.reduce((a, e) => a + e.points, 0);
  return {
    risk_score: score,
    verdict,
    triggers: evidence.filter((e) => e.points > 0).map((e) => `${e.label} · ${e.detail}`),
    mitre_techniques: [...new Set(evidence.map((e) => e.mitre).filter(Boolean))].sort().map((id) => ({ id })),
    evidence,
    contributions: totals,
    uncapped_total: uncapped,
    score_capped: score < uncapped,
  };
}

function recommendationsFor(verdict) {
  const map = {
    MALICIOUS: [
      { priority: "P1", category: "Corroborate and contain", action: "Verify the exact indicator before blocking and hunt in DNS/proxy logs." },
      { priority: "P2", category: "Assess exposure", action: "Check for credential submission or command execution." },
    ],
    SUSPICIOUS: [
      { priority: "P2", category: "Analyst review", action: "Inspect sender context, domain registration, and live reputation via Codespaces/local backend." },
    ],
    INCONCLUSIVE: [
      { priority: "P3", category: "Collect missing evidence", action: "Browser mode cannot call VirusTotal (CORS). Run local Python or Codespaces for full live intel." },
    ],
    LOW_SIGNAL: [
      { priority: "P3", category: "Review weak signals", action: "Check context before escalating." },
    ],
    TRUSTED_ROOT: [
      { priority: "INFO", category: "Check original link", action: "Scan specific paths if linked from a suspicious message." },
    ],
    CLEAN: [
      { priority: "INFO", category: "Continue monitoring", action: "No match in completed checks; confirm delivery context." },
    ],
  };
  return map[verdict] || map.INCONCLUSIVE;
}

export function scoreUrlModel(target, model) {
  if (!model || !Array.isArray(model.coefficients) || model.coefficients.length !== 15) return null;
  const { domain, path, query, url } = target;
  const suffix = domain.split(".").pop() || "";
  const features = [
    Math.min(domain.length, 100),
    (domain.match(/\d/g) || []).length,
    (domain.match(/-/g) || []).length,
    (domain.match(/\./g) || []).length,
    Math.min(path.length, 200),
    Math.min((path.match(/\//g) || []).length, 20),
    Math.min(query.length, 200),
    Math.min((query.match(/=/g) || []).length, 20),
    ((path + query).match(/%[a-f0-9]{2}/gi) || []).length,
    (path.match(/\d/g) || []).length,
    (`${path} ${query}`.match(/\b(?:login|verify|account|secure|signin|password|wallet|kyc)\b/gi) || []).length,
    target.is_ip ? 1 : 0,
    url.startsWith("http://") ? 1 : 0,
    HOSTING.some((s) => domain.endsWith(`.${s}`)) ? 1 : 0,
    ["top", "xyz", "buzz", "icu", "click", "link", "zip"].includes(suffix) ? 1 : 0,
  ];
  let z = model.intercept;
  for (let i = 0; i < features.length; i += 1) {
    z += model.coefficients[i] * features[i];
  }
  const prob = 1 / (1 + Math.exp(-Math.min(35, Math.max(-35, z))));
  return { score: Number(prob.toFixed(4)), flagged: prob >= model.threshold, threshold: model.threshold };
}

function urlLexicalFindings(target, confusables) {
  const confMap = getConfusableMap(confusables);
  const host = target.domain;
  let decodedPath = target.path;
  let decodedQuery = target.query;
  try { decodedPath = decodeURIComponent(target.path); } catch {}
  try { decodedQuery = decodeURIComponent(target.query); } catch {}

  if (target.is_ip && /\b(?:login|signin|sign-in|verify|kyc)\b/i.test(decodedPath)) {
    return [makeFinding("URL_IP_LOGIN", "Browser heuristic", "The sign-in route uses a numeric address in place of a domain.")];
  }
  const root = registrableDomain(host);
  if (!root || target.is_ip) return [];
  const label = root.split(".")[0];
  const unicodeLabel = decodeIdnaLabel(label);
  const skel = skeleton(unicodeLabel, confMap);
  const skeletons = new Set([skel, skel.replaceAll("0", "o"), skel.replaceAll("1", "l"), skel.replaceAll("1", "i")]);
  const lureText = `${host} ${decodedPath} ${decodedQuery}`.toLowerCase().replace(/[_/?.&=-]/g, " ");
  const pqLure = LURES_RE.test(`${decodedPath} ${decodedQuery}`.toLowerCase().replace(/[_/?.&=-]/g, " "));
  const findings = [];

  if (label.startsWith("xn--")) findings.push(makeFinding("PUNYCODE_LABEL", "Browser heuristic", "The registered label uses IDNA encoding."));
  if (SHORTENERS.has(root)) findings.push(makeFinding("URL_SHORTENER", "Browser heuristic", `${root} hides the destination URL.`));
  if (DYNAMIC_DNS.includes(root) || DYNAMIC_DNS.some((s) => host.endsWith(`.${s}`))) {
    findings.push(makeFinding("URL_DYNAMIC_DNS", "Browser heuristic", `${host} uses a dynamic DNS or tunnel provider.`));
  }
  const sharedTenant = HOSTING.some((s) => host.endsWith(`.${s}`));
  if (sharedTenant) findings.push(makeFinding("HOSTED_TENANT", "Browser heuristic", "Registration age applies to the hosting platform."));
  const lowerPath = decodedPath.toLowerCase();
  if (!TRUSTED_ROOTS.has(root) && RISKY_PAYLOAD_EXTS.some((ext) => lowerPath.endsWith(ext))) {
    findings.push(makeFinding("URL_RISKY_PAYLOAD", "Browser heuristic", "Direct link to an executable or package on an untrusted host."));
  }
  if (target.query && LURES_RE.test(decodedPath.toLowerCase().replace(/[_/.-]/g, " "))) {
    const params = new URLSearchParams(target.query);
    for (const [k, v] of params.entries()) {
      if (!REDIRECT_KEYS.has(k.toLowerCase())) continue;
      try {
        const dest = new URL(v, target.url);
        if (registrableDomain(dest.hostname) !== root) {
          findings.push(makeFinding("URL_OFFSITE_REDIRECT", "Browser heuristic", "Sign-in URL redirects to a different domain."));
          break;
        }
      } catch {}
    }
  }
  const emb = decodedPath.match(/h(?:tt|xx)ps?:\/\/([a-z0-9.-]+)/i);
  if (emb && pqLure && registrableDomain(emb[1]) !== root) {
    findings.push(makeFinding("URL_EMBEDDED_URL_LURE", "Browser heuristic", `Path embeds external URL (${registrableDomain(emb[1])}) with a lure.`));
  }
  if (ABUSED_SUFFIXES.has(root.split(".").pop() || "")) {
    findings.push(makeFinding("RISKY_SUFFIX", "Browser heuristic", "Suffix contributes a small context signal."));
  }
  const subs = host.endsWith(`.${root}`) ? host.slice(0, -root.length - 1).split(".").filter(Boolean) : [];
  if (subs.length && subs[0].length >= 16 && shannonEntropy(subs[0].replaceAll("-", "")) >= 3.7 && pqLure) {
    findings.push(makeFinding("URL_HIGH_ENTROPY_SUBDOMAIN", "Browser heuristic", "High-entropy subdomain appears with a lure."));
  }
  for (const [brand, official] of Object.entries(URL_BRANDS)) {
    if (official.includes(root)) continue;
    if (subs.includes(brand) && LURES_RE.test(lureText)) {
      findings.push(makeFinding("URL_BRAND_SUBDOMAIN", "Browser heuristic", `${brand} appears before the actual registered domain, ${root}.`));
      break;
    }
    if (brand.length >= 5 && skeletons.has(brand) && unicodeLabel !== brand) {
      findings.push(makeFinding("BRAND_CONFUSABLE", "Browser heuristic", `The registered label uses characters resembling ${brand}.`));
      break;
    }
    if (brand.length >= 5 && oneEditAway(label, brand)) {
      findings.push(makeFinding("BRAND_LOOKALIKE", "Browser heuristic", `The registered label resembles ${brand}.`));
      break;
    }
    if (new RegExp(`\\b${brand}\\b`, "i").test(host.replaceAll("_", "-")) && LURES_RE.test(lureText)) {
      const rule = sharedTenant && LURES_RE.test(host.replace(/[_.-]/g, " ")) ? "URL_SHARED_TENANT_LURE" : "BRAND_LURE";
      findings.push(makeFinding(rule, "Browser heuristic", `${brand} appears alongside a credential or payment lure.`));
      break;
    }
  }
  return findings;
}

export function unknownRegistration(domain) {
  const isIp = /^(\d+\.){3}\d+$/.test(domain) || domain.includes(":");
  return {
    queried_domain: isIp ? domain : registrableDomain(domain),
    registrar: "Unknown",
    registrar_iana_id: null,
    creation_date: isIp ? "Not applicable" : "Unknown",
    updated_date: "Unknown",
    expiry_date: "Unknown",
    registration_timestamp: null,
    registration_source: null,
    registration_status: isIp ? "not_applicable" : "unavailable",
    domain_age_days: null,
    registration_lifespan_days: null,
    is_registered_within_24h: null,
    is_newly_registered: null,
    abuse_contact: null,
    nameservers: [],
    status: [],
    dnssec: null,
    registrant_org: null,
    registrant_country: null,
    lookup_chain: [],
  };
}

function normalizeEppStatus(raw) {
  if (!Array.isArray(raw)) return [];
  const map = {
    "client hold": "clientHold",
    "server hold": "serverHold",
    "client transfer prohibited": "clientTransferProhibited",
    "server transfer prohibited": "serverTransferProhibited",
    "client delete prohibited": "clientDeleteProhibited",
    "client update prohibited": "clientUpdateProhibited",
  };
  return [...new Set(raw.map((s) => map[String(s).toLowerCase()] || String(s).trim()).filter(Boolean))].slice(0, 10);
}

export async function lookupRdapBrowser(domain, { fetchImpl = globalThis.fetch, now = new Date() } = {}) {
  const reg = unknownRegistration(domain);
  if (reg.registration_status === "not_applicable" || !reg.queried_domain) return reg;
  const root = reg.queried_domain;
  try {
    const resp = await fetchImpl(`https://rdap.org/domain/${encodeURIComponent(root)}`, {
      headers: { Accept: "application/rdap+json, application/json" },
    });
    if (!resp.ok) {
      reg.lookup_chain = [{ source: "rdap.org", status: resp.status === 429 ? "Rate limited" : resp.status === 404 ? "No record" : `HTTP ${resp.status}` }];
      return reg;
    }
    const data = await resp.json();
    const events = Array.isArray(data.events) ? data.events : [];
    const createdRaw = events.find((e) => e.eventAction === "registration")?.eventDate;
    const expiryRaw = events.find((e) => e.eventAction === "expiration")?.eventDate;
    const updatedRaw = events.find((e) => e.eventAction === "last changed")?.eventDate;
    if (expiryRaw) reg.expiry_date = String(expiryRaw).slice(0, 10);
    if (updatedRaw) reg.updated_date = String(updatedRaw).slice(0, 10);
    reg.nameservers = (data.nameservers || []).map((n) => String(n.ldhName || "").toLowerCase()).filter(Boolean).slice(0, 8);
    reg.status = normalizeEppStatus(data.status);
    if (typeof data.secureDNS?.delegationSigned === "boolean") {
      reg.dnssec = data.secureDNS.delegationSigned ? "signed" : "unsigned";
    }
    for (const ent of data.entities || []) {
      if (!ent.roles?.includes("registrar")) continue;
      const pub = (ent.publicIds || []).find((p) => p.type === "IANA Registrar ID");
      if (pub?.identifier) reg.registrar_iana_id = String(pub.identifier);
      const rows = ent.vcardArray?.[1] || [];
      const fn = rows.find((r) => Array.isArray(r) && (r[0] === "fn" || r[0] === "org"));
      if (fn?.[3]) reg.registrar = String(fn[3]).slice(0, 120);
      break;
    }
    if (createdRaw) {
      const created = new Date(createdRaw);
      if (!Number.isNaN(created.getTime()) && created <= now) {
        const diffMs = now.getTime() - created.getTime();
        const ageDays = Math.floor(diffMs / 86400000);
        reg.creation_date = created.toISOString().slice(0, 10);
        reg.registration_timestamp = created.toISOString();
        reg.registration_source = "RDAP (rdap.org)";
        reg.registration_status = "confirmed";
        reg.domain_age_days = ageDays;
        reg.is_registered_within_24h = diffMs < 86400000;
        reg.is_newly_registered = ageDays <= 30;
        if (expiryRaw) {
          const exp = new Date(expiryRaw);
          if (!Number.isNaN(exp.getTime()) && exp >= created) {
            reg.registration_lifespan_days = Math.round((Date.UTC(exp.getUTCFullYear(), exp.getUTCMonth(), exp.getUTCDate()) - Date.UTC(created.getUTCFullYear(), created.getUTCMonth(), created.getUTCDate())) / 86400000);
          }
        }
      }
    }
    reg.lookup_chain = [{ source: "rdap.org", status: reg.registration_status === "confirmed" ? "confirmed" : "No record" }];
  } catch {
    reg.lookup_chain = [{ source: "rdap.org", status: "Unavailable" }];
  }
  return reg;
}

function registrationLabel(whois) {
  if (whois.domain_age_days === null || whois.domain_age_days === undefined) return whois.creation_date;
  const age = whois.is_registered_within_24h ? "Under 24 hours" : `${whois.domain_age_days} days`;
  return `${age} (${whois.creation_date} · ${whois.registration_source})`;
}

export function buildHuntingRules(result) {
  const host = String(result?.target?.domain || "unknown.example").replace(/["\\\r\n]/g, "");
  const safeYara = host.replace(/[^a-zA-Z0-9.-]/g, "_");
  const sigma = `title: PhishMatrix Hunt - ${host}\nstatus: experimental\nlogsource:\n  category: dns\ndetection:\n  selection:\n    query|endswith: '${host}'\n  condition: selection\n`;
  const splunk = `index=proxy OR index=dns "${host}" | stats count by src_ip, dest, query`;
  const sentinel = `DnsEvents | where Name endswith "${host}" | project TimeGenerated, Computer, Name, IPAddresses`;
  const yara = `rule PhishMatrix_${safeYara.replaceAll(".", "_")} {\n  strings:\n    $host = "${host}" ascii wide nocase\n  condition:\n    $host\n}\n`;
  return { sigma, splunk, sentinel, yara };
}

export function analyzeUrlLocal(rawInput, { model = null, confusables = null } = {}) {
  const target = normalizeTargetBrowser(rawInput);
  const findings = urlLexicalFindings(target, confusables);
  const assessed = assessFindings(findings, { coverageSufficient: false });
  const defanged = defangIoc(target.url.split("?", 1)[0], target.domain, target.resolved_ip);
  const out = {
    ...assessed,
    case_id: globalThis.crypto?.randomUUID?.() || `browser-${Date.now()}`,
    timestamp: new Date().toISOString(),
    kind: "url",
    executive_summary: assessed.risk_score >= 25
      ? `Top finding: ${assessed.evidence.find((e) => e.points > 0)?.label}.`
      : "No risk points from local browser checks. VirusTotal requires local Python or Codespaces.",
    reputation_coverage: {
      scope: target.is_ip ? "ip" : "url",
      negative_sources: [],
      sufficient_for_no_match: false,
      trusted_root: false,
      detail: "Browser mode runs local heuristics + RDAP only. Live VirusTotal requires the Python backend.",
    },
    domain_age: "Offline",
    registrar: "Unknown",
    target: { domain: target.domain, resolved_ip: target.resolved_ip, url: defanged.defanged_url, query_redacted: Boolean(target.query), ...defanged },
    forensics: { whois: unknownRegistration(target.domain) },
    providers: {
      "RDAP (rdap.org)": { status: "Offline" },
      VirusTotal: { status: "Requires Python backend" },
    },
    dataset_model: scoreUrlModel(target, model),
    scan_metadata: { mode: "browser-offline", engine_version: VERSION, scan_duration_ms: 0 },
    recommendations: recommendationsFor(assessed.verdict),
  };
  out.hunting_rules = buildHuntingRules(out);
  return out;
}

export async function investigateUrlBrowser(rawInput, { model = null, confusables = null, offline = false, fetchImpl = globalThis.fetch } = {}) {
  const started = performance.now?.() || Date.now();
  const base = analyzeUrlLocal(rawInput, { model, confusables });
  const whois = offline ? unknownRegistration(base.target.domain) : await lookupRdapBrowser(base.target.domain, { fetchImpl });
  const findings = [...base.evidence];
  if (whois.is_newly_registered) {
    findings.push(makeFinding(whois.is_registered_within_24h ? "NRD_24H" : "NRD_30D", whois.registration_source || "RDAP", `${whois.queried_domain} · ${registrationLabel(whois)}`));
  }
  if (whois.status?.some((s) => s === "clientHold" || s === "serverHold")) {
    findings.push(makeFinding("WHOIS_HOLD_STATUS", whois.registration_source || "RDAP", `Hold status: ${whois.status.join(", ")}`));
  }
  if (whois.is_newly_registered && typeof whois.registration_lifespan_days === "number" && whois.registration_lifespan_days <= 370) {
    findings.push(makeFinding("WHOIS_SHORT_LIFESPAN", whois.registration_source || "RDAP", `Short lifespan: ${whois.registration_lifespan_days} days.`));
  }
  const assessed = assessFindings(findings, { coverageSufficient: false });
  const out = {
    ...base,
    ...assessed,
    executive_summary: assessed.risk_score >= 25
      ? `Top finding: ${assessed.evidence.find((e) => e.points > 0)?.label}.`
      : "No risk points from browser checks + RDAP. Live VirusTotal requires the Python backend.",
    domain_age: offline ? "Offline" : registrationLabel(whois),
    registrar: whois.registrar,
    forensics: { whois },
    providers: {
      "RDAP (rdap.org)": { status: offline ? "Offline" : whois.registration_status === "confirmed" ? "Confirmed" : whois.lookup_chain[0]?.status || "Unavailable" },
      VirusTotal: { status: "Requires Python backend" },
    },
    scan_metadata: { mode: offline ? "browser-offline" : "browser-rdap", engine_version: VERSION, scan_duration_ms: Math.round((performance.now?.() || Date.now()) - started) },
    recommendations: recommendationsFor(assessed.verdict),
  };
  out.hunting_rules = buildHuntingRules(out);
  return out;
}

function decodeQuotedPrintable(text) {
  return String(text || "").replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/gi, (_, hex) => {
    try { return String.fromCharCode(Number.parseInt(hex, 16)); } catch { return ""; }
  });
}

function decodeBase64Utf8(text) {
  const clean = String(text || "").replace(/\s+/g, "");
  try {
    if (typeof atob === "function") {
      const bin = atob(clean);
      const bytes = Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    }
    if (typeof Buffer !== "undefined") {
      return Buffer.from(clean, "base64").toString("utf8");
    }
  } catch {}
  return text;
}

function parseHeaders(rawHeaders) {
  const map = new Map();
  const unfolded = rawHeaders.replace(/\r?\n[ \t]+/g, " ");
  for (const line of unfolded.split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    map.set(key, map.has(key) ? `${map.get(key)}\n${val}` : val);
  }
  return map;
}

function parseEmailAddress(header) {
  const m = String(header || "").match(/^(.*?)<([^>]+)>/);
  const display = (m ? m[1] : "").replace(/["']/g, "").trim();
  const addr = (m ? m[2] : header.trim()).trim();
  const domain = addr.includes("@") ? addr.split("@").pop().toLowerCase().replace(/\.+$/, "") : "";
  return { display, addr, domain };
}

export function analyzeEmailLocal(rawEmail, { confusables = null } = {}) {
  const confMap = getConfusableMap(confusables);
  const raw = String(rawEmail || "");
  const splitMatch = raw.match(/\r?\n\r?\n/);
  const hasHeaders = Boolean(splitMatch && /^[A-Za-z-]+:\s/.test(raw));
  const headText = hasHeaders ? raw.slice(0, splitMatch.index) : "";
  const bodyRaw = hasHeaders ? raw.slice(splitMatch.index + splitMatch[0].length) : raw;
  const headers = parseHeaders(headText);
  const cte = (headers.get("content-transfer-encoding") || "").toLowerCase();
  const bodyText = cte.includes("quoted-printable")
    ? decodeQuotedPrintable(bodyRaw)
    : cte.includes("base64")
    ? decodeBase64Utf8(bodyRaw)
    : bodyRaw;
  const plainBody = bodyText.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
  const cleanBody = plainBody.replace(INVISIBLE_RE, "");

  const rows = [];
  const addRow = (rule_id, label, category, severity, points, source, matched_evidence, note, detail = label) => {
    if (rows.some((r) => r.rule_id === rule_id && r.points >= points)) return;
    rows.push({ rule_id, label, category, severity, points, source, matched_evidence: String(matched_evidence).slice(0, 320), false_positive_note: note, detail, mitre: null });
  };

  if (/\b(?:revised|updated|new|changed)\s+(?:bank|account|beneficiary|remittance|ifsc|routing)\b|\bneft\b.*\b(?:revised|new|updated)\b/i.test(cleanBody) && !/\b(?:have not|never)\s+changed\b/i.test(cleanBody)) {
    addRow("BEC_BANK_DETAIL_CHANGE", "Changed payment destination", "payment", "HIGH", 35, "Message body", cleanBody.slice(0, 180), "Independently call the vendor on file before changing payment details.");
  }
  if (/\b(?:urgent|immediately|within\s+\d+\s*(?:hours?|hrs?|minutes?)|dispatch\s+hold|strictly\s+confidential|do\s+not\s+call)\b/i.test(cleanBody) && /\b(?:pay(?:ment)?|wire\s+transfer|neft|rtgs|remittance|invoice|transfer|hold)\b/i.test(cleanBody)) {
    addRow("BEC_EXECUTIVE_PRESSURE", "Payment instruction with urgency or secrecy", "pressure", "MEDIUM", 28, "Message body", cleanBody.slice(0, 180), "Confirm transfer urgency through a known voice channel.");
  }
  if (/\b(?:reply|send|email)\s+(?:me\s+)?(?:with\s+)?(?:your\s+)?(?:password|otp|one[- ]time\s+code|passcode)\b/i.test(cleanBody)) {
    addRow("EMAIL_CREDENTIAL_REPLY", "Message asks the recipient to send a password or one-time code", "email", "HIGH", 35, "Message body", cleanBody.slice(0, 180), "Verify with your help desk on a known number.");
  }
  if (/\b(?:password|account|mailbox)\b.*\b(?:expire|suspend|lock|deactivate)\b.*\b(?:within|today|immediately|\d+\s*hours?)\b/i.test(cleanBody)) {
    addRow("EMAIL_CREDENTIAL_DEADLINE", "Urgent credential or account deadline", "email", "MEDIUM", 20, "Message body", cleanBody.slice(0, 180), "Check your normal IT portal directly.");
  }

  if (INVISIBLE_RE.test(bodyText) && rows.some((r) => r.rule_id === "BEC_BANK_DETAIL_CHANGE")) {
    addRow("EMAIL_HIDDEN_KEYWORD", "Invisible character interrupts a targeted keyword", "obfuscation", "MEDIUM", 8, "Message body", "Invisible Unicode characters detected", "Inspect decoded original text.");
  }

  const from = parseEmailAddress(headers.get("from") || "");
  const replyTo = parseEmailAddress(headers.get("reply-to") || "");
  const hasFraud = rows.some((r) => r.points >= 20);
  const roleMatch = /\b(?:IT support|accounts payable|HR|admin(?:istrator)?|help\s?desk|CEO|CFO|payroll|finance department)\b/i.test(from.display);
  if (from.domain && roleMatch) {
    const isFree = FREE_MAIL.has(registrableDomain(from.domain));
    const wt = isFree && hasFraud ? 18 : hasFraud ? 12 : isFree ? 4 : 0;
    addRow("EMAIL_ROLE_DOMAIN", "Claimed identity uses an unexpected sender domain", "identity", wt >= 12 ? "MEDIUM" : "LOW", wt, "From", headers.get("from") || "", "Verify sender against the directory.");
  }
  if (from.domain && replyTo.domain && registrableDomain(from.domain) !== registrableDomain(replyTo.domain)) {
    addRow("EMAIL_REPLY_TO", "Reply-To uses a different domain", "email", "HIGH", 0, "Reply-To", headers.get("reply-to") || "", "Verify reply routing delegation.");
    if (hasFraud) addRow("EMAIL_ROUTE_RISK", "External mail route with independent fraud evidence", "routing", "HIGH", 16, "Reply-To", headers.get("reply-to") || "", "Review reply routing in gateway logs.");
  }
  if (from.domain) {
    const fromLabel = decodeIdnaLabel(from.domain.split(".")[0]);
    const fromSkel = skeleton(fromLabel, confMap);
    for (const [brand, official] of Object.entries(EMAIL_BRANDS)) {
      if (official.includes(registrableDomain(from.domain))) continue;
      if (brand.length >= 5 && fromSkel === brand && fromLabel !== brand) {
        addRow("EMAIL_HOMOGRAPH", "Visually confusable identity", "spoof", "CRITICAL", 45, "From", from.domain, "Compare codepoints with the published domain.");
        break;
      }
    }
  }
  if (rows.some((r) => r.rule_id === "BEC_BANK_DETAIL_CHANGE") && rows.some((r) => r.rule_id === "BEC_EXECUTIVE_PRESSURE") && (roleMatch || rows.some((r) => r.rule_id === "EMAIL_HOMOGRAPH"))) {
    addRow("BEC_PAYMENT_DIVERSION", "Payment diversion with a suspect identity and pressure", "correlation", "HIGH", 18, "Correlated email evidence", cleanBody.slice(0, 140), "Independently verify PO, vendor master, and approval chain.");
  }

  // Attachment filenames (single-level Content-Disposition inspection)
  const fileMatches = [...raw.matchAll(/filename\*?=(?:"([^"]+)"|([^;\r\n]+))/gi)];
  for (const m of fileMatches) {
    const fname = (m[1] || m[2] || "").trim();
    if (/[\u202a-\u202e\u2066-\u2069]/.test(fname)) {
      addRow("EMAIL_BIDI_FILENAME", "Attachment name contains bidirectional override characters", "attachment", "HIGH", 28, "Attachment", fname, "Inspect logical extension carefully.");
    }
    if (/\.(?:pdf|docx?|xlsx?|png|jpe?g|txt)\.(?:exe|js|vbs|iso|html?|svg|lnk|bat|ps1|scr)$/i.test(fname)) {
      addRow("EMAIL_DOUBLE_EXTENSION", "Attachment has a misleading double extension", "attachment", "HIGH", 34, "Attachment", fname, "Do not open double-extension attachments.");
    } else if (/\.(?:exe|js|vbs|scr|bat|ps1|hta|lnk)$/i.test(fname)) {
      addRow("EMAIL_ACTIVE_ATTACHMENT", "Attachment name has an executable or script extension", "attachment", "HIGH", 25, "Attachment", fname, "Quarantine before inspection.");
    }
  }

  // Link & link-mismatch inspection
  const extractedUrls = [];
  const anchorRe = /<a\b[^>]*href=["'](https?:\/\/[^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let linkMismatch = false;
  for (const m of bodyText.matchAll(anchorRe)) {
    const href = m[1];
    const label = m[2].replace(/<[^>]+>/g, "").trim();
    extractedUrls.push({ url: href });
    const labelDomain = label.match(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b/i)?.[1]?.toLowerCase();
    try {
      const destHost = new URL(href).hostname.toLowerCase();
      if (labelDomain && registrableDomain(labelDomain) !== registrableDomain(destHost)) {
        linkMismatch = true;
        addRow("EMAIL_LINK_MISMATCH", "Email link label differs from destination", "email", "HIGH", 28, "HTML link", `${labelDomain} -> ${destHost}`, "Verify underlying destination before clicking.");
      }
    } catch {}
  }
  for (const m of bodyText.matchAll(/https?:\/\/[^\s<>"')]+/gi)) {
    if (!extractedUrls.some((u) => u.url === m[0])) extractedUrls.push({ url: m[0] });
  }
  if (linkMismatch && /\b(?:enter your password|sign in|login|verify your account)\b/i.test(cleanBody)) {
    addRow("EMAIL_CREDENTIAL_PORTAL", "Credential entry requested with a deceptive destination", "email", "HIGH", 30, "HTML body", cleanBody.slice(0, 140), "Compare with the published sign-in portal.");
  }

  rows.sort((a, b) => b.points - a.points || a.rule_id.localeCompare(b.rule_id));
  const totals = {};
  let score = 0;
  for (const r of rows) {
    const room = (EMAIL_CAPS[r.category] ?? 100) - (totals[r.category] || 0);
    const contrib = Math.min(r.points, Math.max(0, room), 100 - score);
    r.score_contribution = contrib;
    if (contrib > 0) totals[r.category] = (totals[r.category] || 0) + contrib;
    score += contrib;
  }
  const verdict = score >= 80 ? "HIGH_CONFIDENCE_PHISHING" : score >= 50 ? "LIKELY_PHISHING" : score >= 20 ? "SUSPICIOUS" : "LOW_RISK";
  const uncapped = rows.reduce((a, r) => a + r.points, 0);
  return {
    kind: "email",
    case_id: globalThis.crypto?.randomUUID?.() || `email-${Date.now()}`,
    timestamp: new Date().toISOString(),
    analysis_scope: hasHeaders && headers.has("received") ? "Full headers analyzed (browser mode)" : "Partial headers analyzed (body-only mode)",
    risk_score: score,
    email_risk_score: score,
    verdict,
    triggers: rows.filter((r) => r.score_contribution > 0).map((r) => r.label),
    evidence: rows,
    contributions: totals,
    uncapped_total: uncapped,
    score_capped: score < uncapped,
    extracted_urls: extractedUrls.slice(0, 20),
    executive_summary: rows.some((r) => r.score_contribution > 0)
      ? `Top email signal: ${rows[0].label}.`
      : "No scored findings in browser email analysis.",
    scan_metadata: { mode: "browser-offline", engine_version: VERSION, scan_duration_ms: 0 },
    recommendations: score >= 20
      ? [{ priority: "P2", category: "Verify independently", action: "Confirm sender identity and URLs through an out-of-band channel." }]
      : [{ priority: "INFO", category: "Low observed risk", action: "A low score cannot certify a sender as safe." }],
  };
}

export function analyzeHtmlLocal(html, contextUrl = null) {
  const src = String(html || "");
  const contextRoot = contextUrl ? (() => { try { return registrableDomain(new URL(contextUrl).hostname); } catch { return ""; } })() : "";
  const findings = [];

  const inspectForm = (action, hasPw, hasOtp) => {
    if (!hasPw && !hasOtp) return;
    if (/discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot/i.test(action)) {
      findings.push(makeFinding("HTML_WEBHOOK_FORM", "Browser DOM", "Credential form submits to a messaging webhook."));
    } else if (/^mailto:/i.test(action)) {
      findings.push(makeFinding("HTML_PASSWORD_MAILTO", "Browser DOM", "Credential form targets a mailto: client."));
    } else if (/^http:\/\//i.test(action) && hasPw) {
      findings.push(makeFinding("HTML_INSECURE_PASSWORD", "Browser DOM", "Password field submits over plain HTTP."));
    }
    if (/^https?:\/\//i.test(action)) {
      try {
        const destRoot = registrableDomain(new URL(action).hostname);
        if (contextRoot && destRoot !== contextRoot) {
          findings.push(makeFinding(hasPw ? "HTML_CROSS_ORIGIN_FORM" : "HTML_OTP_CROSS_ORIGIN", "Browser DOM", `Form posts to ${destRoot}, different from ${contextRoot}.`));
        }
      } catch {}
    }
  };

  const inspectLink = (href, labelText) => {
    const labelDomain = String(labelText || "").match(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b/i)?.[1]?.toLowerCase();
    if (!labelDomain || !/^https?:\/\//i.test(href)) return;
    try {
      const destHost = new URL(href).hostname.toLowerCase();
      if (registrableDomain(labelDomain) !== registrableDomain(destHost)) {
        findings.push(makeFinding("HTML_LINK_MISMATCH", "Browser DOM", `Link displays ${labelDomain} but points to ${destHost}.`));
      }
    } catch {}
  };

  if (typeof DOMParser !== "undefined") {
    const doc = new DOMParser().parseFromString(src, "text/html");
    for (const form of doc.querySelectorAll("form")) {
      if (form.closest("template, noscript")) continue;
      const action = form.getAttribute("action") || "";
      const hasPw = [...form.querySelectorAll("input[type='password']")].some((el) => !el.hasAttribute("disabled"));
      const hasOtp = [...form.querySelectorAll("input[autocomplete='one-time-code']")].some((el) => !el.hasAttribute("disabled"));
      inspectForm(action, hasPw, hasOtp);
    }
    for (const a of doc.querySelectorAll("a[href]")) {
      if (a.closest("template, noscript")) continue;
      inspectLink(a.getAttribute("href") || "", a.textContent || "");
    }
  } else {
    const stripped = src
      .replace(/<!--[\s\S]*?-->/g, " ")
      .replace(/<(?:template|noscript|textarea|style)\b[^>]*>[\s\S]*?<\/(?:template|noscript|textarea|style)>/gi, " ");
    const withoutScripts = stripped.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ");
    for (const m of withoutScripts.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
      const action = m[1].match(/\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
      const actionVal = action ? (action[1] ?? action[2] ?? action[3] ?? "") : "";
      let hasPw = false;
      let hasOtp = false;
      for (const inp of m[2].matchAll(/<input\b([^>]*)>/gi)) {
        const attrs = inp[1];
        if (/\bdisabled\b/i.test(attrs)) continue;
        if (/\btype\s*=\s*["']?password["']?(?=[\s/>]|$)/i.test(attrs)) hasPw = true;
        if (/\bautocomplete\s*=\s*["']?one-time-code["']?(?=[\s/>]|$)/i.test(attrs)) hasOtp = true;
      }
      inspectForm(actionVal, hasPw, hasOtp);
    }
    for (const m of withoutScripts.matchAll(/<a\b[^>]*href\s*=\s*["'](https?:\/\/[^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)) {
      inspectLink(m[1], m[2].replace(/<[^>]+>/g, " "));
    }
  }

  if (/verify you are human|win\s*\+\s*r/i.test(src) && /navigator\.clipboard\.writeText\s*\(\s*["'][^"']*(?:powershell|cmd|mshta|curl)/i.test(src)) {
    findings.push(makeFinding("HTML_CLIPBOARD_EXEC", "Browser DOM", "Prompt encourages pasting a copied shell command."));
  }
  const assessed = assessFindings(findings, { coverageSufficient: false });
  return {
    ...assessed,
    kind: "html",
    case_id: globalThis.crypto?.randomUUID?.() || `html-${Date.now()}`,
    timestamp: new Date().toISOString(),
    target: contextUrl ? { defanged_url: contextUrl.replaceAll(".", "[.]") } : {},
    executive_summary: assessed.risk_score >= 25
      ? `Top HTML finding: ${assessed.evidence.find((e) => e.points > 0)?.label}.`
      : "No scored DOM findings in inert HTML sample.",
    scan_metadata: { mode: "browser-offline", engine_version: VERSION, scan_duration_ms: 0 },
    recommendations: recommendationsFor(assessed.verdict),
  };
}
