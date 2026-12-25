"""
ShadowHorn Keyless Domain & Infrastructure Recon Engine (Pillar 2)
Zero-API-key attack surface & infrastructure reconnaissance running concurrently:
  1. Full DNS enumeration (A, AAAA, MX, NS, TXT, CNAME, CAA, SOA, DMARC) via DoH
  2. Certificate Transparency subdomain discovery (crt.sh)
  3. Standardized RDAP registration / ASN / network intelligence (rdap.org)
  4. Shodan InternetDB enrichment (open ports, CPEs, CVEs, tags — 100% free & keyless)
  5. Live TLS certificate inspection (issuer, expiry, SANs)
  6. HTTP security header audit with A-F grading
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlparse

import aiohttp

from email_osint import detect_mx_provider

logger = logging.getLogger(__name__)

USER_AGENT = "ShadowHorn-OSINT/1.2 (+https://github.com/ShadowHorn-io/ShadowHorn)"
DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,63}$"
)
DMARC_POLICY_RE = re.compile(r"\bp=(none|quarantine|reject)\b", re.IGNORECASE)
MAX_SUBDOMAINS = 250
MAX_INTERNETDB_IPS = 5

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS", 25),
    ("content-security-policy", "CSP", 25),
    ("x-content-type-options", "X-Content-Type-Options", 15),
    ("x-frame-options", "X-Frame-Options", 15),
    ("referrer-policy", "Referrer-Policy", 10),
    ("permissions-policy", "Permissions-Policy", 10),
]


def normalize_target(raw: str) -> tuple[str, str]:
    """Normalize a domain, URL, email, or IP into (target, target_type).

    Returns target_type in {"domain", "ip"}. Raises ValueError for invalid or
    non-public IP inputs (prevents internal/SSRF probing).
    """
    val = (raw or "").strip()
    if not val:
        raise ValueError("Target domain or IP is required")

    if "://" in val:
        parsed = urlparse(val)
        val = parsed.hostname or ""
    elif "@" in val and " " not in val:
        val = val.rsplit("@", 1)[-1]
    else:
        val = val.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in val and val.count(":") == 1:
            host_part, port_part = val.rsplit(":", 1)
            if port_part.isdigit():
                val = host_part

    val = val.strip().strip("[]").rstrip(".").lower()
    if not val:
        raise ValueError("Invalid domain or IP target")

    # Check IPv4 / IPv6 first (handles compressed IPv6 properly via stdlib ipaddress)
    try:
        ip_obj = ipaddress.ip_address(val)
        if not ip_obj.is_global:
            raise ValueError("Only public routable IP addresses are supported for recon")
        return str(ip_obj), "ip"
    except ValueError as exc:
        if "Only public" in str(exc):
            raise

    if not DOMAIN_RE.match(val):
        raise ValueError(f"Invalid domain or IP address: {raw!r}")
    return val, "domain"


def is_valid_subdomain_of(candidate: str, root_domain: str) -> bool:
    """Return True if candidate is a clean subdomain of root_domain."""
    c = (candidate or "").strip().lower().rstrip(".")
    if c.startswith("*."):
        c = c[2:]
    if not c or c == root_domain or not c.endswith("." + root_domain):
        return False
    return bool(DOMAIN_RE.match(c))


def grade_security_headers(headers: dict[str, str]) -> dict[str, Any]:
    """Audit HTTP response headers and compute a 0-100 score + A-F grade."""
    lower = {k.lower(): v for k, v in (headers or {}).items()}
    present: dict[str, str] = {}
    missing: list[str] = []
    score = 0

    for hdr_key, label, weight in SECURITY_HEADERS:
        val = lower.get(hdr_key)
        if val:
            present[label] = val[:240]
            score += weight
        else:
            missing.append(label)

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "grade": grade,
        "present": present,
        "missing": missing,
        "server": lower.get("server"),
        "powered_by": lower.get("x-powered-by"),
    }


def parse_rdap_domain(data: dict[str, Any]) -> dict[str, Any]:
    """Extract registrar, dates, status flags, and nameservers from RDAP JSON."""
    events: dict[str, str] = {}
    for ev in data.get("events") or []:
        action = ev.get("eventAction")
        date = ev.get("eventDate")
        if action and date:
            events[action] = date

    registrar = None
    for ent in data.get("entities") or []:
        roles = [r.lower() for r in (ent.get("roles") or [])]
        if "registrar" in roles:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        registrar = str(item[3])
                        break
            if not registrar and ent.get("handle"):
                registrar = str(ent["handle"])
            if registrar:
                break

    nameservers = sorted({
        str(ns.get("ldhName", "")).lower().rstrip(".")
        for ns in (data.get("nameservers") or [])
        if ns.get("ldhName")
    })

    return {
        "found": True,
        "registrar": registrar,
        "created": events.get("registration"),
        "updated": events.get("last changed") or events.get("last update of RDAP database"),
        "expires": events.get("expiration"),
        "status": data.get("status") or [],
        "nameservers": nameservers[:10],
    }


def parse_rdap_ip(data: dict[str, Any]) -> dict[str, Any]:
    """Extract network CIDR, handle, name, and country from IP RDAP JSON."""
    return {
        "found": True,
        "handle": data.get("handle"),
        "name": data.get("name"),
        "country": data.get("country"),
        "start_address": data.get("startAddress"),
        "end_address": data.get("endAddress"),
        "ip_version": data.get("ipVersion"),
        "type": data.get("type"),
        "status": data.get("status") or [],
    }


async def _doh_query(session: aiohttp.ClientSession, name: str, rrtype: str) -> tuple[list[str], bool]:
    url = f"https://cloudflare-dns.com/dns-query?name={quote(name)}&type={quote(rrtype)}"
    headers = {"Accept": "application/dns-json", "User-Agent": USER_AGENT}
    try:
        async with session.get(url, headers=headers) as resp:
            if resp.status != 200:
                return [], False
            data = await resp.json(content_type=None)
            ad_flag = bool(data.get("AD", False))
            answers = data.get("Answer") or []
            values = []
            for ans in answers:
                d = str(ans.get("data", "")).strip('"').rstrip(".")
                if d and d not in values:
                    values.append(d)
            return values, ad_flag
    except Exception:
        return [], False


async def enumerate_dns(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    """Query A, AAAA, MX, NS, TXT, CNAME, CAA, SOA, and DMARC in parallel via DoH."""
    rrtypes = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "CAA", "SOA"]
    tasks = [_doh_query(session, domain, rt) for rt in rrtypes]
    tasks.append(_doh_query(session, f"_dmarc.{domain}", "TXT"))
    results = await asyncio.gather(*tasks)

    records: dict[str, list[str]] = {}
    dnssec_validated = False
    for rt, (vals, ad) in zip(rrtypes, results[:-1]):
        records[rt] = vals[:20]
        if rt == "A" and ad:
            dnssec_validated = True

    dmarc_vals, _ = results[-1]
    spf = next((t for t in records.get("TXT", []) if t.lower().startswith("v=spf1")), None)
    dmarc = next((t for t in dmarc_vals if t.lower().startswith("v=dmarc1")), None)
    dmarc_policy = None
    if dmarc:
        m = DMARC_POLICY_RE.search(dmarc)
        if m:
            dmarc_policy = m.group(1).lower()

    # Keep only valid global IPv4 addresses for InternetDB enrichment
    ipv4s = []
    for cand in records.get("A", []):
        try:
            ip = ipaddress.ip_address(cand)
            if ip.version == 4 and ip.is_global:
                ipv4s.append(str(ip))
        except ValueError:
            continue

    return {
        "records": records,
        "ipv4": ipv4s,
        "ipv6": records.get("AAAA", []),
        "dnssec": dnssec_validated,
        "email_security": {
            "mail_provider": detect_mx_provider(records.get("MX", [])),
            "has_spf": spf is not None,
            "spf": spf,
            "has_dmarc": dmarc is not None,
            "dmarc": dmarc,
            "dmarc_policy": dmarc_policy,
            "has_caa": len(records.get("CAA", [])) > 0,
        },
    }


async def discover_subdomains_crtsh(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    """Enumerate subdomains via Certificate Transparency logs (crt.sh, keyless)."""
    url = f"https://crt.sh/?q={quote('%.' + domain)}&output=json"
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    try:
        async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=12)) as resp:
            if resp.status != 200:
                return {"count": 0, "subdomains": [], "issuers": [], "source": "crt.sh", "error": f"HTTP {resp.status}"}
            raw = await resp.json(content_type=None)
            if not isinstance(raw, list):
                return {"count": 0, "subdomains": [], "issuers": [], "source": "crt.sh"}

            subs: set[str] = set()
            issuers: set[str] = set()
            for entry in raw:
                issuer = (entry.get("issuer_name") or "").strip()
                if issuer:
                    for part in issuer.split(","):
                        p = part.strip()
                        if p.startswith("O="):
                            issuers.add(p[2:].strip('"'))
                name_val = entry.get("name_value") or ""
                for line in str(name_val).splitlines():
                    c = line.strip().lower().lstrip("*.")
                    if is_valid_subdomain_of(c, domain):
                        subs.add(c)

            sorted_subs = sorted(subs)
            return {
                "count": len(sorted_subs),
                "subdomains": sorted_subs[:MAX_SUBDOMAINS],
                "truncated": len(sorted_subs) > MAX_SUBDOMAINS,
                "issuers": sorted(issuers)[:15],
                "source": "crt.sh",
            }
    except Exception as exc:
        return {"count": 0, "subdomains": [], "issuers": [], "source": "crt.sh", "error": type(exc).__name__}


async def probe_rdap(session: aiohttp.ClientSession, target: str, target_type: str) -> dict[str, Any]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"}
    candidates = [target]
    if target_type == "domain":
        labels = target.split(".")
        if len(labels) > 2:
            candidates.append(".".join(labels[-2:]))

    last_status = None
    for cand in candidates:
        endpoint = f"https://rdap.org/{target_type}/{quote(cand)}"
        try:
            async with session.get(endpoint, headers=headers) as resp:
                last_status = resp.status
                if resp.status != 200:
                    continue
                data = await resp.json(content_type=None)
                if not isinstance(data, dict):
                    continue
                parsed = parse_rdap_domain(data) if target_type == "domain" else parse_rdap_ip(data)
                if cand != target:
                    parsed["queried_apex"] = cand
                return parsed
        except Exception as exc:
            return {"found": False, "error": type(exc).__name__}

    return {"found": False, "error": f"HTTP {last_status}" if last_status else "not_found"}


async def probe_internetdb_ip(session: aiohttp.ClientSession, ip: str) -> dict[str, Any]:
    """Query Shodan InternetDB (100% free, unlimited, keyless open ports & CVEs)."""
    url = f"https://internetdb.shodan.io/{quote(ip)}"
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    try:
        async with session.get(url, headers=headers) as resp:
            if resp.status == 404:
                return {"ip": ip, "found": False, "ports": [], "cves": [], "cpes": [], "hostnames": [], "tags": []}
            if resp.status != 200:
                return {"ip": ip, "found": False, "ports": [], "cves": [], "cpes": [], "hostnames": [], "tags": [], "error": f"HTTP {resp.status}"}
            data = await resp.json(content_type=None)
            return {
                "ip": ip,
                "found": True,
                "ports": sorted(data.get("ports") or []),
                "cves": sorted(data.get("vulns") or []),
                "cpes": data.get("cpes") or [],
                "hostnames": data.get("hostnames") or [],
                "tags": data.get("tags") or [],
            }
    except Exception as exc:
        return {"ip": ip, "found": False, "ports": [], "cves": [], "cpes": [], "hostnames": [], "tags": [], "error": type(exc).__name__}


def inspect_tls_sync(host: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    """Inspect a host's live TLS certificate (issuer, expiry, SAN domains)."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()
    except Exception as exc:
        return {"available": False, "error": type(exc).__name__}

    subject = dict(x[0] for x in (cert.get("subject") or []) if x)
    issuer = dict(x[0] for x in (cert.get("issuer") or []) if x)
    sans = sorted({val.lower() for kind, val in (cert.get("subjectAltName") or []) if kind == "DNS"})

    not_after_raw = cert.get("notAfter")
    days_remaining = None
    if not_after_raw:
        try:
            exp_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_remaining = (exp_dt - datetime.now(timezone.utc)).days
        except ValueError:
            pass

    return {
        "available": True,
        "protocol": version,
        "cipher": cipher[0] if cipher else None,
        "common_name": subject.get("commonName"),
        "issuer_org": issuer.get("organizationName") or issuer.get("commonName"),
        "not_before": cert.get("notBefore"),
        "not_after": not_after_raw,
        "days_remaining": days_remaining,
        "sans": sans[:50],
    }


async def probe_http_headers(session: aiohttp.ClientSession, target: str) -> dict[str, Any]:
    """Fetch HTTP response headers over HTTPS (falling back to HTTP) and grade security posture."""
    headers = {"User-Agent": USER_AGENT}
    for scheme in ("https", "http"):
        url = f"{scheme}://{target}/"
        try:
            async with session.head(url, headers=headers, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=5, connect=3)) as resp:
                audit = grade_security_headers(dict(resp.headers))
                audit["url"] = str(resp.url)
                audit["status_code"] = resp.status
                audit["available"] = True
                return audit
        except Exception:
            continue
    return {"available": False, "grade": "N/A", "score": 0, "present": {}, "missing": []}


async def recon_target_async(target: str, timeout: float = 15.0) -> dict[str, Any]:
    """Run full keyless domain/IP infrastructure reconnaissance concurrently."""
    clean_target, target_type = normalize_target(target)
    started = time.perf_counter()

    client_timeout = aiohttp.ClientTimeout(total=timeout, connect=5.0)
    async with aiohttp.ClientSession(timeout=client_timeout) as session:
        if target_type == "domain":
            dns_info, ct_info, rdap_info, tls_info, http_info = await asyncio.gather(
                enumerate_dns(session, clean_target),
                discover_subdomains_crtsh(session, clean_target),
                probe_rdap(session, clean_target, "domain"),
                asyncio.to_thread(inspect_tls_sync, clean_target),
                probe_http_headers(session, clean_target),
            )
            ips_to_enrich = (dns_info.get("ipv4") or [])[:MAX_INTERNETDB_IPS]
        else:
            dns_info = {"records": {}, "ipv4": [clean_target] if ":" not in clean_target else [], "ipv6": [clean_target] if ":" in clean_target else [], "dnssec": False, "email_security": {}}
            ct_info = {"count": 0, "subdomains": [], "issuers": [], "source": "n/a"}
            rdap_info, http_info = await asyncio.gather(
                probe_rdap(session, clean_target, "ip"),
                probe_http_headers(session, clean_target),
            )
            tls_info = {"available": False}
            ips_to_enrich = [clean_target] if ":" not in clean_target else []

        internetdb_results = []
        if ips_to_enrich:
            internetdb_results = list(
                await asyncio.gather(*(probe_internetdb_ip(session, ip) for ip in ips_to_enrich))
            )

    all_ports = sorted({p for item in internetdb_results for p in item.get("ports") or []})
    all_cves = sorted({c for item in internetdb_results for c in item.get("cves") or []})
    all_cpes = sorted({c for item in internetdb_results for c in item.get("cpes") or []})
    all_tags = sorted({t for item in internetdb_results for t in item.get("tags") or []})
    all_hostnames = sorted({h for item in internetdb_results for h in item.get("hostnames") or []})

    san_domains = sorted({
        s.lstrip("*.")
        for s in (tls_info.get("sans") or [])
        if s.lstrip("*.") != clean_target
    })

    return {
        "target": clean_target,
        "target_type": target_type,
        "elapsed_seconds": round(time.perf_counter() - started, 2),
        "dns": dns_info,
        "subdomains": ct_info,
        "rdap": rdap_info,
        "internetdb": internetdb_results,
        "tls": tls_info,
        "http_headers": http_info,
        "summary": {
            "resolved_ips": dns_info.get("ipv4", []) + dns_info.get("ipv6", []),
            "open_ports": all_ports,
            "cves": all_cves,
            "cpes": all_cpes[:20],
            "tags": all_tags,
            "hostnames": all_hostnames[:20],
            "subdomains_count": ct_info.get("count", 0),
            "http_security_grade": http_info.get("grade", "N/A"),
            "dnssec": dns_info.get("dnssec", False),
        },
        "pivots": {
            "ips": dns_info.get("ipv4", []) + dns_info.get("ipv6", []),
            "cves": all_cves,
            "san_domains": san_domains[:30],
            "subdomains_sample": (ct_info.get("subdomains") or [])[:25],
        },
    }


def recon_target(target: str) -> dict[str, Any]:
    """Synchronous entry point for Flask routes and scripts."""
    return asyncio.run(recon_target_async(target))
