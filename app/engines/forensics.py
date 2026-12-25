import asyncio
import os
import re
import socket
import time
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from urllib.parse import urljoin, urlsplit

import httpx
import tldextract

from app.engines.provider_http import MAX_PROVIDER_BYTES, failure, request_json
from app.security import AMBIGUOUS_IP, printable

PUBLIC_SUFFIXES = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
WHOIS_SERVERS = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "in": "whois.nixiregistry.in",
    "org": "whois.pir.org",
    "info": "whois.nic.info",
    "io": "whois.nic.io",
    "co": "whois.nic.co",
    "ai": "whois.nic.ai",
    "xyz": "whois.nic.xyz",
    "app": "whois.nic.google",
    "dev": "whois.nic.google",
    "top": "whois.nic.top",
    "buzz": "whois.nic.buzz",
    "icu": "whois.nic.icu",
    "online": "whois.nic.online",
    "site": "whois.nic.site",
    "shop": "whois.nic.shop",
    "uk": "whois.nic.uk",
    "de": "whois.denic.de",
    "me": "whois.nic.me",
    "biz": "whois.nic.biz",
    "club": "whois.nic.club",
    "vip": "whois.nic.vip",
    "live": "whois.nic.live",
    "pro": "whois.nic.pro",
    "us": "whois.nic.us",
    "ca": "whois.cira.ca",
    "au": "whois.auda.org.au",
}
NEW_DOMAIN_MAX_DAYS = 30
RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
BUILTIN_RDAP = {
    "com": "https://rdap.verisign.com/com/v1/",
    "net": "https://rdap.verisign.com/net/v1/",
    "in": "https://rdap.nixiregistry.in/rdap/",
}
bootstrap_cache = {"retry_at": 0.0, "services": {}}


def trusted_registry_base(base: str) -> bool:
    if not isinstance(base, str) or not base.startswith("https://"):
        return False
    try:
        parts = urlsplit(base)
        host = parts.hostname
        if not host or "." not in host or parts.netloc != host or parts.query or parts.fragment:
            return False
        if host.endswith((".local", ".internal", ".localhost", ".lan", ".arpa", ".home")):
            return False
        if AMBIGUOUS_IP.fullmatch(host):
            return False
        try:
            ip_address(host)
            return False
        except ValueError:
            pass
        return not host.replace(".", "").isdigit()
    except ValueError:
        return False


def _normalize_epp_status(raw) -> list[str]:
    if not raw:
        return []
    tokens = []
    items = raw if isinstance(raw, list) else re.split(r"[,;\n]+", str(raw))
    for item in items:
        text = re.sub(r"\s*https?://\S+", "", str(item)).strip()
        if not text:
            continue
        # Handle space-delimited EPP tokens in WhoisXML (e.g. "clientHold clientTransferProhibited")
        # and human-readable RDAP tokens (e.g. "client hold", "client transfer prohibited").
        lowered = text.lower()
        canonical_map = {
            "client hold": "clientHold",
            "server hold": "serverHold",
            "client transfer prohibited": "clientTransferProhibited",
            "server transfer prohibited": "serverTransferProhibited",
            "client delete prohibited": "clientDeleteProhibited",
            "client update prohibited": "clientUpdateProhibited",
            "active": "active",
            "ok": "ok",
        }
        if lowered in canonical_map:
            tokens.append(canonical_map[lowered])
        else:
            for part in text.split():
                clean = printable(part, 60)
                if clean and clean not in tokens:
                    tokens.append(clean)
    return list(dict.fromkeys(tokens))[:10]


async def registry_base(client: httpx.AsyncClient, tld: str) -> str | None:
    if tld in BUILTIN_RDAP:
        return BUILTIN_RDAP[tld]
    now = time.monotonic()
    if now >= bootstrap_cache["retry_at"]:
        bootstrap_cache["retry_at"] = now + 60
        try:
            status, data = await request_json(client, "GET", RDAP_BOOTSTRAP)
            if status == 200:
                services = {}
                for suffixes, urls in data["services"]:
                    base = next((url for url in urls if trusted_registry_base(url)), None)
                    if base:
                        services.update(dict.fromkeys(suffixes, base))
                if services:
                    bootstrap_cache.update(services=services, retry_at=now + 86400)
        except (httpx.HTTPError, TimeoutError, TypeError, ValueError, KeyError):
            pass
    return bootstrap_cache["services"].get(tld)


def raw_socket_whois(domain: str) -> dict:
    server = WHOIS_SERVERS.get(domain.rsplit(".", 1)[-1])
    if not server:
        return {}
    deadline = time.monotonic() + 2.0
    try:
        with socket.create_connection((server, 43), timeout=2.0) as sock:
            sock.sendall(f"{domain}\r\n".encode("ascii"))
            response = bytearray()
            while len(response) < 65536:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return {}
                sock.settimeout(remaining)
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response.extend(chunk)
    except OSError:
        return {}

    fields = {}
    statuses = []
    nameservers = []
    for line in response.decode("utf-8", errors="replace").splitlines():
        name, separator, value = line.partition(":")
        if not separator or not value.strip():
            continue
        key = name.strip().lower()
        val = value.strip()
        if key == "domain status":
            statuses.append(val)
        elif key == "name server":
            nameservers.append(printable(val.split()[0], 253).lower())
        else:
            fields.setdefault(key, val)
    return {
        "registrar": fields.get("registrar"),
        "creation_date": fields.get("creation date") or fields.get("created on"),
        "updated_date": fields.get("updated date") or fields.get("last modified"),
        "expiry_date": fields.get("registry expiry date") or fields.get("expiration date"),
        "abuse_contact": fields.get("registrar abuse contact email"),
        "status": statuses,
        "nameservers": nameservers[:8],
        "dnssec": fields.get("dnssec"),
    }


def parse_registration_time(value: str, now: datetime) -> tuple[datetime, bool] | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    if normalized.endswith(" UTC"):
        normalized = normalized[:-4].replace(" ", "T") + "+00:00"
    try:
        registered = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    date_only = len(normalized) == 10
    if date_only:
        registered = registered.replace(tzinfo=timezone.utc)
    elif registered.tzinfo is None:
        return None
    else:
        try:
            registered = registered.astimezone(timezone.utc)
        except OverflowError:
            return None
    if registered > now:
        return None
    return registered, date_only


def _parse_any_date(value: str | None) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip()
    if normalized.endswith(" UTC"):
        normalized = normalized[:-4].replace(" ", "T") + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def registrable_domain(hostname: str) -> str:
    return PUBLIC_SUFFIXES(hostname).top_domain_under_public_suffix


def unknown_registration(domain: str) -> dict:
    root = registrable_domain(domain)
    try:
        ip_address(domain)
        status = "not_applicable"
    except ValueError:
        status = "unavailable"
    return {
        "queried_domain": root or domain,
        "registrar": "Unknown",
        "registrar_iana_id": None,
        "creation_date": "Not applicable" if status == "not_applicable" else "Unknown",
        "updated_date": "Unknown",
        "expiry_date": "Unknown",
        "registration_timestamp": None,
        "registration_source": None,
        "registration_status": status,
        "domain_age_days": None,
        "registration_lifespan_days": None,
        "is_registered_within_24h": None,
        "is_newly_registered": None,
        "abuse_contact": None,
        "nameservers": [],
        "status": [],
        "dnssec": None,
        "registrant_org": None,
        "registrant_country": None,
        "lookup_chain": [],
    }


def _apply_rdap(registration: dict, data: dict, root: str, now: datetime) -> tuple[datetime, bool] | None:
    if data.get("ldhName", "").lower().rstrip(".") != root:
        return None
    events = data.get("events", [])
    dates = (
        parse_registration_time(event.get("eventDate"), now)
        for event in events
        if isinstance(event, dict) and event.get("eventAction") == "registration"
    )
    created = max((date for date in dates if date is not None), default=None)
    expiry_raw = next(
        (event["eventDate"] for event in events
         if isinstance(event, dict) and event.get("eventAction") == "expiration"
         and isinstance(event.get("eventDate"), str)),
        None,
    )
    if expiry_raw:
        registration["expiry_date"] = expiry_raw[:10]
    updated_raw = next(
        (event["eventDate"] for event in events
         if isinstance(event, dict) and event.get("eventAction") == "last changed"
         and isinstance(event.get("eventDate"), str)),
        None,
    )
    if updated_raw:
        registration["updated_date"] = updated_raw[:10]
    registration["nameservers"] = [
        printable(entry["ldhName"], 253).lower()
        for entry in data.get("nameservers", [])
        if isinstance(entry, dict) and isinstance(entry.get("ldhName"), str)
    ][:8]
    if data.get("status"):
        registration["status"] = _normalize_epp_status(data.get("status"))
    secure_dns = data.get("secureDNS")
    if isinstance(secure_dns, dict) and isinstance(secure_dns.get("delegationSigned"), bool):
        registration["dnssec"] = "signed" if secure_dns["delegationSigned"] else "unsigned"
    for entity in data.get("entities", []):
        if not isinstance(entity, dict) or "registrar" not in (entity.get("roles") or []):
            continue
        for pub in entity.get("publicIds") or []:
            if isinstance(pub, dict) and pub.get("type") == "IANA Registrar ID" and pub.get("identifier"):
                registration["registrar_iana_id"] = printable(str(pub["identifier"]), 20)
                break
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
            name = next((row[3] for row in vcard[1] if isinstance(row, list) and len(row) > 3
                         and row[0] in ("fn", "org") and isinstance(row[3], str)), None)
            if name:
                registration["registrar"] = printable(name, 120)
        for sub in entity.get("entities") or []:
            if isinstance(sub, dict) and "abuse" in (sub.get("roles") or []):
                sub_vcard = sub.get("vcardArray")
                if isinstance(sub_vcard, list) and len(sub_vcard) == 2 and isinstance(sub_vcard[1], list):
                    email = next((row[3] for row in sub_vcard[1] if isinstance(row, list) and len(row) > 3
                                  and row[0] == "email" and isinstance(row[3], str)), None)
                    if email:
                        registration["abuse_contact"] = printable(email, 254)
        break
    return created


async def _lookup_whoisxml(client: httpx.AsyncClient, root: str, key: str, now: datetime) -> tuple[dict, tuple[datetime, bool] | None, str]:
    status, data = await request_json(
        client, "GET", "https://www.whoisxmlapi.com/whoisserver/WhoisService",
        params={"apiKey": key, "domainName": root, "outputFormat": "JSON"},
    )
    if status != 200:
        return {}, None, failure(status)
    rec = data.get("WhoisRecord") or {}
    if not isinstance(rec, dict) or not rec:
        return {}, None, "No record"
    reg_data = rec.get("registryData") if isinstance(rec.get("registryData"), dict) else {}
    created_raw = rec.get("createdDateNormalized") or rec.get("createdDate") or reg_data.get("createdDate")
    updated_raw = rec.get("updatedDateNormalized") or rec.get("updatedDate")
    expiry_raw = rec.get("expiresDateNormalized") or rec.get("expiresDate")
    registrant = rec.get("registrant") if isinstance(rec.get("registrant"), dict) else {}
    ns_obj = rec.get("nameServers") if isinstance(rec.get("nameServers"), dict) else {}
    parsed = {
        "registrar": printable(rec["registrarName"], 120) if rec.get("registrarName") else None,
        "registrar_iana_id": printable(str(rec["registrarIANAID"]), 20) if rec.get("registrarIANAID") else None,
        "updated_date": updated_raw[:10] if isinstance(updated_raw, str) else None,
        "expiry_date": expiry_raw[:10] if isinstance(expiry_raw, str) else None,
        "status": _normalize_epp_status(rec.get("status")),
        "nameservers": [printable(n, 253).lower() for n in (ns_obj.get("hostNames") or []) if isinstance(n, str)][:8],
        "registrant_org": printable(registrant["organization"], 120) if registrant.get("organization") else None,
        "registrant_country": printable(registrant["country"], 40) if registrant.get("country") else None,
        "abuse_contact": printable(rec["contactEmail"], 254) if rec.get("contactEmail") else None,
    }
    return parsed, parse_registration_time(created_raw, now), "confirmed" if created_raw else "No record"


async def _lookup_ip2whois(client: httpx.AsyncClient, root: str, key: str, now: datetime) -> tuple[dict, tuple[datetime, bool] | None, str]:
    status, data = await request_json(
        client, "GET", "https://api.ip2whois.com/v2",
        params={"key": key, "domain": root},
    )
    if status != 200:
        return {}, None, failure(status)
    if not isinstance(data, dict) or not data.get("create_date"):
        return {}, None, "No record"
    reg = data.get("registrar") if isinstance(data.get("registrar"), dict) else {}
    registrant = data.get("registrant") if isinstance(data.get("registrant"), dict) else {}
    parsed = {
        "registrar": printable(reg["name"], 120) if reg.get("name") else None,
        "registrar_iana_id": printable(str(reg["iana_id"]), 20) if reg.get("iana_id") else None,
        "updated_date": data["update_date"][:10] if isinstance(data.get("update_date"), str) else None,
        "expiry_date": data["expire_date"][:10] if isinstance(data.get("expire_date"), str) else None,
        "status": _normalize_epp_status(data.get("status")),
        "nameservers": [printable(n, 253).lower() for n in (data.get("nameservers") or []) if isinstance(n, str)][:8],
        "registrant_org": printable(registrant["organization"], 120) if registrant.get("organization") else None,
        "registrant_country": printable(registrant["country"], 40) if registrant.get("country") else None,
    }
    return parsed, parse_registration_time(data.get("create_date"), now), "confirmed"


async def _lookup_apilayer_whois(client: httpx.AsyncClient, root: str, key: str, now: datetime) -> tuple[dict, tuple[datetime, bool] | None, str]:
    status, data = await request_json(
        client, "GET", "https://api.apilayer.com/whois/query",
        headers={"apikey": key}, params={"domain": root},
    )
    if status != 200:
        return {}, None, failure(status)
    rec = data.get("result") if isinstance(data.get("result"), dict) else {}
    if not rec:
        return {}, None, "No record"
    created_raw = rec.get("creation_date")
    if isinstance(created_raw, list):
        created_raw = created_raw[0] if created_raw else None
    expiry_raw = rec.get("expiration_date")
    if isinstance(expiry_raw, list):
        expiry_raw = expiry_raw[0] if expiry_raw else None
    updated_raw = rec.get("updated_date")
    if isinstance(updated_raw, list):
        updated_raw = updated_raw[0] if updated_raw else None
    parsed = {
        "registrar": printable(rec["registrar"], 120) if rec.get("registrar") else None,
        "updated_date": updated_raw[:10] if isinstance(updated_raw, str) else None,
        "expiry_date": expiry_raw[:10] if isinstance(expiry_raw, str) else None,
        "status": _normalize_epp_status(rec.get("status")),
        "nameservers": [printable(n, 253).lower() for n in (rec.get("name_servers") or []) if isinstance(n, str)][:8],
        "dnssec": printable(str(rec["dnssec"]).lower(), 24) if rec.get("dnssec") else None,
        "registrant_country": printable(rec["country"], 40) if rec.get("country") else None,
    }
    return parsed, parse_registration_time(created_raw, now), "confirmed" if created_raw else "No record"


async def _lookup_rdap_org_safe(client: httpx.AsyncClient, root: str) -> tuple[int, dict]:
    endpoint = f"https://rdap.org/domain/{root}"
    async with asyncio.timeout(4.0):
        async with client.stream(
            "GET", endpoint, headers={"Accept": "application/rdap+json, application/json", "Accept-Encoding": "identity"},
            follow_redirects=False,
        ) as response:
            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("location", "")
                target = urljoin(endpoint, location)
                parts = urlsplit(target)
                origin = f"{parts.scheme}://{parts.netloc}/"
                if not trusted_registry_base(origin) or parts.query or parts.fragment:
                    return 403, {}
                return await request_json(client, "GET", target)
            if response.status_code != 200:
                return response.status_code, {}
            body = bytearray()
            async for part in response.aiter_bytes(16384):
                body.extend(part)
                if len(body) > MAX_PROVIDER_BYTES:
                    return 502, {}
    import json
    try:
        data = json.loads(body)
        return (200, data) if isinstance(data, dict) else (502, {})
    except (ValueError, RecursionError):
        return 502, {}


def _merge_registration(registration: dict, parsed: dict) -> None:
    for field, value in parsed.items():
        if not value:
            continue
        if field in ("registrar", "updated_date", "expiry_date"):
            if registration.get(field) in (None, "Unknown"):
                registration[field] = value
        elif not registration.get(field):
            registration[field] = value


async def lookup_whois_rdap(client: httpx.AsyncClient, domain: str) -> dict:
    root = registrable_domain(domain)
    registration = unknown_registration(domain)
    if not root:
        return registration

    now = datetime.now(timezone.utc)
    created = None
    source = "RDAP"
    chain = []

    # Tier 1: Authoritative RDAP (built-in or IANA bootstrap)
    direct_rdap_answered = False
    try:
        base = await registry_base(client, root.rsplit(".", 1)[-1])
        if base:
            status, data = await request_json(client, "GET", base.rstrip("/") + "/domain/" + root)
            if status == 200:
                direct_rdap_answered = data.get("ldhName", "").lower().rstrip(".") == root
                created = _apply_rdap(registration, data, root, now)
                chain.append({"source": "RDAP", "status": "confirmed" if created else "No record"})
            else:
                chain.append({"source": "RDAP", "status": failure(status) if status != 404 else "No record"})
    except (httpx.HTTPError, TimeoutError, ValueError, AttributeError, TypeError):
        chain.append({"source": "RDAP", "status": "Unavailable"})

    # Tier 2: Configured HTTPS WHOIS API fallback (works where port 43 is blocked)
    if not created:
        for env_key, label, fn in (
            ("WHOISXML_API_KEY", "WhoisXML", _lookup_whoisxml),
            ("IP2WHOIS_API_KEY", "IP2WHOIS", _lookup_ip2whois),
            ("APILAYER_WHOIS_API_KEY", "APILayer WHOIS", _lookup_apilayer_whois),
        ):
            api_key = os.getenv(env_key, "").strip()
            if not api_key:
                continue
            try:
                parsed, api_created, api_status = await fn(client, root, api_key, now)
                _merge_registration(registration, parsed)
                chain.append({"source": label, "status": api_status})
                if api_created:
                    created = api_created
                    source = label
                    break
            except (httpx.HTTPError, TimeoutError, ValueError, AttributeError, TypeError):
                chain.append({"source": label, "status": "Unavailable"})

    # Tier 3: Universal rdap.org single safe HTTPS redirect fallback
    if not created and not direct_rdap_answered:
        try:
            status, data = await _lookup_rdap_org_safe(client, root)
            if status == 200:
                created = _apply_rdap(registration, data, root, now)
                if created:
                    source = "RDAP (rdap.org)"
                chain.append({"source": "rdap.org", "status": "confirmed" if created else "No record"})
            else:
                chain.append({"source": "rdap.org", "status": "Rejected redirect" if status == 403 else ("No record" if status == 404 else failure(status))})
        except (httpx.HTTPError, TimeoutError, ValueError, AttributeError, TypeError):
            chain.append({"source": "rdap.org", "status": "Unavailable"})

    # Tier 4: Expanded port-43 socket WHOIS fallback
    if not created and root.rsplit(".", 1)[-1] in WHOIS_SERVERS:
        source = "WHOIS"
        try:
            raw = await asyncio.wait_for(asyncio.to_thread(raw_socket_whois, root), timeout=2.5)
        except TimeoutError:
            raw = {}
        created = parse_registration_time(raw.get("creation_date"), now)
        _merge_registration(registration, {
            "registrar": printable(raw["registrar"], 120) if raw.get("registrar") else None,
            "updated_date": raw["updated_date"][:10] if isinstance(raw.get("updated_date"), str) else None,
            "expiry_date": raw["expiry_date"][:10] if isinstance(raw.get("expiry_date"), str) else None,
            "abuse_contact": printable(raw["abuse_contact"], 254) if raw.get("abuse_contact") else None,
            "status": _normalize_epp_status(raw.get("status")),
            "nameservers": raw.get("nameservers") or [],
            "dnssec": printable(raw["dnssec"].lower(), 24) if raw.get("dnssec") else None,
        })
        chain.append({"source": "WHOIS", "status": "confirmed" if created else "Unavailable"})

    registration["lookup_chain"] = chain
    if created:
        registered, date_only = created
        age = now - registered
        within_24h = registered.date() == now.date() if date_only else age < timedelta(days=1)
        expiry_dt = _parse_any_date(registration.get("expiry_date"))
        lifespan_days = max(0, (expiry_dt.date() - registered.date()).days) if expiry_dt and expiry_dt.date() >= registered.date() else None
        registration.update(
            creation_date=registered.date().isoformat(),
            registration_timestamp=None if date_only else registered.isoformat(),
            registration_source=source,
            registration_status="confirmed",
            domain_age_days=age.days,
            registration_lifespan_days=lifespan_days,
            is_registered_within_24h=within_24h,
            is_newly_registered=age.days <= NEW_DOMAIN_MAX_DAYS,
        )
    return registration
