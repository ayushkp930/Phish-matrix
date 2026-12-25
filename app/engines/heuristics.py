"""Local lexical signals for likely brand impersonation and URL phishing cues."""

import math
import re
from collections import Counter
from ipaddress import ip_address
from urllib.parse import parse_qsl, unquote, urlsplit

import idna

from app.email_unicode import skeleton as unicode_skeleton
from app.engines.forensics import registrable_domain
from app.scoring import Finding, finding
from app.whitelist import GLOBAL_TRUSTED_DOMAINS, INDIAN_TRUSTED_DOMAINS

# Conservative list imported by app.email_identity — keep tight to avoid email false positives.
BRANDS = {
    "microsoft": {"microsoft.com", "microsoftonline.com", "office.com", "live.com"},
    "google": {"google.com", "google.co.in"},
    "paypal": {"paypal.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk"},
    "netflix": {"netflix.com"},
    "github": {"github.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbicard.com"},
    "hdfc": {"hdfcbank.com", "hdfc.com"},
    "icici": {"icicibank.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "indiapost": {"indiapost.gov.in"},
    "parivahan": {"parivahan.gov.in"},
}

# Expanded global + Indian catalogue for URL lexical checks (requires DNS label boundary / lure pairing).
URL_BRANDS = {
    **BRANDS,
    "facebook": {"facebook.com", "meta.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "adobe": {"adobe.com"},
    "zoom": {"zoom.us"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "citibank": {"citi.com", "citibank.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "metamask": {"metamask.io"},
    "telegram": {"telegram.org", "t.me"},
    "discord": {"discord.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
    "axisbank": {"axisbank.com"},
    "kotak": {"kotak.com"},
    "pnbindia": {"pnbindia.in"},
    "bankofbaroda": {"bankofbaroda.in"},
    "irctc": {"irctc.co.in"},
    "incometax": {"incometax.gov.in"},
    "uidai": {"uidai.gov.in"},
    "digilocker": {"digilocker.gov.in"},
    "epfindia": {"epfindia.gov.in"},
    "flipkart": {"flipkart.com"},
    "zomato": {"zomato.com"},
    "swiggy": {"swiggy.com"},
    "airtel": {"airtel.in"},
    "jio": {"jio.com"},
}

TRUSTED_ROOTS = GLOBAL_TRUSTED_DOMAINS | INDIAN_TRUSTED_DOMAINS
ABUSED_SUFFIXES = {
    "top", "xyz", "buzz", "icu", "click", "link", "zip",
    "tk", "ml", "ga", "cf", "gq", "cfd", "sbs", "rest", "quest", "cam", "monster", "loan", "support", "help", "mov", "bar",
}
HOSTING = {"github.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "web.app"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "ow.ly", "lnkd.in"}
DYNAMIC_DNS = {"duckdns.org", "ngrok-free.app", "ngrok.io", "trycloudflare.com", "serveo.net", "no-ip.com", "hopto.org", "zapto.org", "ddns.net"}
RISKY_PAYLOAD_EXTS = (".apk", ".exe", ".scr", ".msi", ".bat", ".ps1", ".hta", ".vbs", ".iso", ".dmg")
LURES = r"\b(?:login|sign(?:[ -]?in)?|verify|kyc|account|unlock|update|reward|payment|e[ -]?challan|refund|password|wallet|otp)\b"
CONFUSABLES = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "і": "i", "ѕ": "s", "ӏ": "l", "ο": "o", "0": "o"})
REDIRECT_KEYS = {"redirect", "redirect_uri", "return", "returnurl", "next", "continue", "return_to"}
EMBEDDED_URL_RE = re.compile(r"h(?:tt|xx)ps?://([a-z0-9.-]+)", re.I)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def offsite_redirect(path: str, query: str, root: str) -> bool:
    if not query or not re.search(LURES, re.sub(r"[_/.-]", " ", unquote(path).lower())):
        return False
    try:
        fields = parse_qsl(query, max_num_fields=40)
    except ValueError:
        return False
    for key, value in fields:
        if key.lower() not in REDIRECT_KEYS:
            continue
        try:
            target = urlsplit(value)
            host = target.hostname
            if (target.scheme in {"http", "https"} or not target.scheme) and host:
                if (registrable_domain(host) or host) != root:
                    return True
        except ValueError:
            continue
    return False


def one_edit_away(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        differences = [i for i, (left, right) in enumerate(zip(a, b)) if left != right]
        return len(differences) == 1 or (
            len(differences) == 2 and differences[1] == differences[0] + 1
            and a[differences[0]] == b[differences[1]] and a[differences[1]] == b[differences[0]]
        )
    short, long = sorted((a, b), key=len)
    first = next((i for i, (left, right) in enumerate(zip(short, long)) if left != right), len(short))
    return short[first:] == long[first + 1:]


def lexical_findings(host: str, path: str, query: str) -> list[Finding]:
    decoded_path = unquote(path)
    decoded_query = unquote(query)
    if re.search(r"\b(?:login|signin|sign-in|verify|kyc)\b", decoded_path, re.I):
        try:
            ip_address(host)
        except ValueError:
            pass
        else:
            return [finding("URL_IP_LOGIN", "URL heuristic", "The sign-in route uses a numeric address in place of a domain.")]
    root = registrable_domain(host) or host
    if not root:
        return []
    label = root.split(".", 1)[0]
    try:
        unicode_label = idna.decode(label)
    except idna.IDNAError:
        unicode_label = label
    basic = unicode_label.translate(CONFUSABLES)
    uni_skel = unicode_skeleton(unicode_label)
    skeletons = {basic, basic.replace("1", "l"), basic.replace("1", "i"), uni_skel, uni_skel.replace("0", "o"), uni_skel.replace("1", "l")}
    lure_text = re.sub(r"[_/?.&=-]", " ", f"{host} {decoded_path} {decoded_query}".lower())
    path_query_lure = bool(re.search(LURES, re.sub(r"[_/?.&=-]", " ", f"{decoded_path} {decoded_query}".lower())))
    findings = []
    if label.startswith("xn--"):
        findings.append(finding("PUNYCODE_LABEL", "URL heuristic", "The registered label uses IDNA encoding."))
    if root in SHORTENERS:
        findings.append(finding("URL_SHORTENER", "URL heuristic", f"{root} hides the destination URL."))
    if root in DYNAMIC_DNS or any(host.endswith("." + suffix) for suffix in DYNAMIC_DNS):
        findings.append(finding("URL_DYNAMIC_DNS", "URL heuristic", f"{host} uses a dynamic DNS or ephemeral tunnel provider."))
    shared_tenant = any(host.endswith("." + suffix) for suffix in HOSTING)
    if shared_tenant:
        findings.append(finding("HOSTED_TENANT", "URL heuristic", "Registration age is for the hosting platform, not the tenant."))
    if root not in TRUSTED_ROOTS and decoded_path.lower().endswith(RISKY_PAYLOAD_EXTS):
        ext = decoded_path.lower().rsplit(".", 1)[-1]
        findings.append(finding("URL_RISKY_PAYLOAD", "URL heuristic", f"Direct download link ends in .{ext} on an untrusted host."))
    if offsite_redirect(path, query, root):
        findings.append(finding("URL_OFFSITE_REDIRECT", "URL heuristic", "A login or payment path carries a redirect parameter naming a different site. Destination omitted."))
    if "%40" in path or "%40" in query:
        findings.append(finding("URL_AT_AUTHORITY", "URL heuristic", "Encoded @ character may obfuscate the apparent URL destination."))
    emb = EMBEDDED_URL_RE.search(decoded_path)
    if emb:
        emb_root = registrable_domain(emb.group(1).lower()) or emb.group(1).lower()
        if emb_root != root and path_query_lure:
            findings.append(finding("URL_EMBEDDED_URL_LURE", "URL heuristic", f"Path embeds an external URL ({emb_root}) alongside a lure."))
    if root.rsplit(".", 1)[-1] in ABUSED_SUFFIXES:
        findings.append(finding("RISKY_SUFFIX", "URL heuristic", "Suffix contributes a small context signal."))
    subdomains = host[:-len(root)].strip(".").split(".") if host.endswith("." + root) else []
    if subdomains and len(subdomains[0]) >= 16 and _shannon_entropy(subdomains[0].replace("-", "")) >= 3.7 and path_query_lure:
        findings.append(finding("URL_HIGH_ENTROPY_SUBDOMAIN", "URL heuristic", "Long random-looking subdomain appears with a credential or payment lure."))
    for brand, official in URL_BRANDS.items():
        if root in official:
            continue
        if brand in subdomains and re.search(LURES, lure_text):
            findings.append(finding("URL_BRAND_SUBDOMAIN", "URL heuristic", f"{brand} appears before the actual registered domain, {root}."))
            break
        if len(brand) >= 5 and brand in skeletons and unicode_label != brand:
            findings.append(finding("BRAND_CONFUSABLE", "URL heuristic", f"The registered label uses characters that resemble {brand}."))
            break
        if len(brand) >= 5 and one_edit_away(label, brand):
            findings.append(finding("BRAND_LOOKALIKE", "URL heuristic", f"The registered label resembles {brand}."))
            break
        if re.search(rf"\b{brand}\b", host.replace("_", "-")) and re.search(LURES, lure_text):
            tenant_cue = shared_tenant and re.search(LURES, re.sub(r"[_.-]", " ", host))
            rule = "URL_SHARED_TENANT_LURE" if tenant_cue else "BRAND_LURE"
            findings.append(finding(rule, "URL heuristic", f"{brand} appears alongside a credential or payment lure."))
            break
    return findings
