"""
ShadowHorn Keyless Domain & Attack-Surface Recon Engine
Zero-API-key attack surface & infrastructure reconnaissance running concurrently:
  1. Full DNS enumeration (A, AAAA, MX, NS, TXT, CNAME, CAA, SOA, DMARC) via DoH
  2. Multi-source passive subdomain discovery (crt.sh + HackerTarget + AlienVault OTX)
  3. Standardized RDAP registration & ASN / BGP / Org network intelligence
  4. Shodan InternetDB enrichment (open ports, CPEs, CVEs, tags — 100% free & keyless)
  5. Live TLS certificate inspection (issuer, expiry, SANs)
  6. Live HTTP probing + web tech-stack fingerprinting across root & discovered subdomains
  7. robots.txt / security.txt disclosure & Wayback Machine historical endpoint discovery
"""

from __future__ import annotations

import asyncio
import html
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
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

MAX_SUBDOMAINS = 250
MAX_INTERNETDB_IPS = 5
MAX_LIVE_WEB_PROBES = 12
MAX_BODY_BYTES = 65536

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS", 25),
    ("content-security-policy", "CSP", 25),
    ("x-content-type-options", "X-Content-Type-Options", 15),
    ("x-frame-options", "X-Frame-Options", 15),
    ("referrer-policy", "Referrer-Policy", 10),
    ("permissions-policy", "Permissions-Policy", 10),
]

INTERESTING_PATH_RE = re.compile(
    r"(/api/|/v[1-4]/|/graphql|/swagger|/openapi|/admin|/login|/auth|/oauth|/sso|/portal|/dashboard|"
    r"/wp-admin|/wp-json|/jenkins|/grafana|/kibana|/metrics|/debug|/config|/backup|\.json$|\.xml$|\.yaml$|\.yml$|\.env$|\.sql$|\.bak$)",
    re.IGNORECASE,
)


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


def extract_html_title(body: str) -> str | None:
    """Safely extract and normalize the HTML <title> tag."""
    if not body:
        return None
    m = TITLE_RE.search(body)
    if not m:
        return None
    cleaned = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()
    return cleaned[:140] if cleaned else None


def detect_tech_stack(headers: dict[str, str], body: str = "") -> list[str]:
    """Fingerprint CDN/WAF, web servers, frameworks, CMS, and DevOps apps from HTTP response."""
    lower = {k.lower(): str(v) for k, v in (headers or {}).items()}
    server = lower.get("server", "").lower()
    powered = lower.get("x-powered-by", "").lower()
    via = lower.get("via", "").lower()
    cookies = lower.get("set-cookie", "").lower()
    html_lc = (body or "")[:MAX_BODY_BYTES].lower()

    found: list[str] = []

    def add(name: str) -> None:
        if name not in found:
            found.append(name)

    # CDN / WAF / Hosting
    if "cloudflare" in server or "cf-ray" in lower:
        add("Cloudflare")
    if "cloudfront" in via or "x-amz-cf-id" in lower:
        add("AWS CloudFront")
    if "fastly" in via or "x-served-by" in lower and "cache-" in lower.get("x-served-by", "").lower():
        add("Fastly")
    if "akamai" in server or "x-akamai-transformed" in lower:
        add("Akamai")
    if "vercel" in server or "x-vercel-id" in lower:
        add("Vercel")
    if "netlify" in server or "x-nf-request-id" in lower:
        add("Netlify")
    if "github.com" in server or "x-github-request-id" in lower:
        add("GitHub")
    if "imperva" in via or "incap_ses" in cookies or "x-iinfo" in lower:
        add("Imperva WAF")
    if "sucuri" in server or "x-sucuri-id" in lower:
        add("Sucuri WAF")
    if "azure" in lower.get("x-ms-ref", "").lower() or "x-azure-ref" in lower:
        add("Azure Front Door")

    # Web servers
    if "nginx" in server:
        add("Nginx")
    if "apache" in server:
        add("Apache")
    if "litespeed" in server:
        add("LiteSpeed")
    if "caddy" in server:
        add("Caddy")
    if "microsoft-iis" in server:
        add("Microsoft IIS")
    if "envoy" in server:
        add("Envoy")
    if "openresty" in server:
        add("OpenResty")
    if "gunicorn" in server:
        add("Gunicorn")

    # Backend frameworks / runtimes
    if "express" in powered:
        add("Express.js")
    if "next.js" in powered or "__next_data__" in html_lc or "/_next/static" in html_lc:
        add("Next.js")
    if "nuxt" in powered or "__nuxt__" in html_lc or "/_nuxt/" in html_lc:
        add("Nuxt")
    if "php" in powered or "phpsessid" in cookies:
        add("PHP")
    if "asp.net" in powered or "x-aspnet-version" in lower or "asp.net_sessionid" in cookies:
        add("ASP.NET")
    if "laravel_session" in cookies:
        add("Laravel")
    if "csrftoken" in cookies and ("django" in html_lc or "csrfmiddlewaretoken" in html_lc):
        add("Django")
    if "jsessionid" in cookies:
        add("Java / Servlet")
    if "_rails_session" in cookies or "x-runtime" in lower and "ruby" in powered:
        add("Ruby on Rails")

    # Frontend / CMS / DevOps / Security apps
    if "wp-content/" in html_lc or "wp-includes/" in html_lc or "wordpress" in html_lc:
        add("WordPress")
    if "drupal" in lower.get("x-generator", "").lower() or "drupal-settings-json" in html_lc:
        add("Drupal")
    if "cdn.shopify.com" in html_lc or "x-shopid" in lower:
        add("Shopify")
    if "data-reactroot" in html_lc or "__react" in html_lc:
        add("React")
    if "ng-version=" in html_lc:
        add("Angular")
    if "svelte-" in html_lc or "__sveltekit" in html_lc:
        add("SvelteKit")
    if "grafana" in html_lc and ("grafana-app" in html_lc or "window.grafanabootdata" in html_lc):
        add("Grafana")
    if "gitlab" in html_lc and ("gon.gitlab_url" in html_lc or "_gitlab_session" in cookies):
        add("GitLab")
    if "x-jenkins" in lower:
        add("Jenkins")
    if "kbn-name" in lower:
        add("Kibana")
    if "swagger-ui" in html_lc or "openapi" in html_lc and "swagger" in html_lc:
        add("Swagger / OpenAPI")
    if "okta" in html_lc and "oktacdn.com" in html_lc:
        add("Okta")
    if "keycloak" in html_lc or "kc_restart" in cookies:
        add("Keycloak")

    return found[:12]


def parse_robots_disallow(text: str, limit: int = 25) -> list[str]:
    """Extract unique Disallow paths from a robots.txt body."""
    paths: list[str] = []
    seen: set[str] = set()
    for line in (text or "").splitlines():
        clean = line.split("#", 1)[0].strip()
        if clean.lower().startswith("disallow:"):
            val = clean.split(":", 1)[1].strip()
            if val and val != "/" and val not in seen:
                seen.add(val)
                paths.append(val[:140])
                if len(paths) >= limit:
                    break
    return paths


def parse_hackertarget_subdomains(text: str, root_domain: str) -> list[str]:
    """Parse `subdomain,ip` CSV lines returned by HackerTarget hostsearch."""
    subs: set[str] = set()
    if not text or "API count exceeded" in text or "error" in text[:40].lower():
        return []
    for line in text.splitlines():
        host = line.split(",", 1)[0].strip().lower()
        if is_valid_subdomain_of(host, root_domain):
            subs.add(host)
    return sorted(subs)


def parse_rapiddns_subdomains(html_text: str, root_domain: str) -> list[str]:
    """Extract clean subdomains from RapidDNS HTML table cells."""
    if not html_text:
        return []
    pattern = re.compile(r"<td>([a-zA-Z0-9._-]+\." + re.escape(root_domain) + r")</td>", re.IGNORECASE)
    subs = {
        m.group(1).strip().lower()
        for m in pattern.finditer(html_text)
        if is_valid_subdomain_of(m.group(1), root_domain)
    }
    return sorted(subs)


def parse_certspotter_subdomains(entries: list[dict[str, Any]], root_domain: str) -> list[str]:
    """Extract clean subdomains from CertSpotter CT issuance JSON."""
    subs: set[str] = set()
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        for name in entry.get("dns_names") or []:
            c = str(name).strip().lower().lstrip("*.")
            if is_valid_subdomain_of(c, root_domain):
                subs.add(c)
    return sorted(subs)


def parse_urlscan_results(data: dict[str, Any], root_domain: str) -> dict[str, Any]:
    """Extract subdomains, live/observed URLs, and public IPv4s from urlscan.io search JSON."""
    subs: set[str] = set()
    ips: set[str] = set()
    endpoints: list[dict[str, str]] = []
    seen_urls: set[str] = set()

    for item in (data.get("results") or [])[:40]:
        if not isinstance(item, dict):
            continue
        page = item.get("page") or {}
        task = item.get("task") or {}
        host = str(page.get("domain") or task.get("domain") or "").strip().lower()
        if is_valid_subdomain_of(host, root_domain):
            subs.add(host)
        ip_str = str(page.get("ip") or "").strip()
        if ip_str:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if ip_obj.version == 4 and ip_obj.is_global:
                    ips.add(str(ip_obj))
            except ValueError:
                pass
        url = str(page.get("url") or task.get("url") or "").strip()
        if url and url.startswith(("http://", "https://")) and url not in seen_urls:
            seen_urls.add(url)
            endpoints.append({
                "url": url[:220],
                "status": str(page.get("status") or ""),
                "mime": str(page.get("mimeType") or ""),
            })

    return {
        "subdomains": sorted(subs),
        "ips": sorted(ips),
        "endpoints": endpoints[:25],
    }


def classify_interesting_wayback_urls(rows: list[list[str]], limit: int = 30) -> dict[str, Any]:
    """Split Wayback CDX rows into interesting high-value endpoints and general sample URLs."""
    interesting: list[dict[str, str]] = []
    sample: list[dict[str, str]] = []
    seen_urls: set[str] = set()

    for row in rows or []:
        if not isinstance(row, list) or not row:
            continue
        url = str(row[0]).strip()
        if not url or url.lower() == "original" or url in seen_urls:
            continue
        seen_urls.add(url)
        status = str(row[1]) if len(row) > 1 else ""
        mime = str(row[2]) if len(row) > 2 else ""
        item = {"url": url[:220], "status": status, "mime": mime}
        parsed_path = urlparse(url).path or ""
        if INTERESTING_PATH_RE.search(parsed_path):
            if len(interesting) < limit:
                interesting.append(item)
        elif len(sample) < 15:
            sample.append(item)

    return {
        "total_seen": len(seen_urls),
        "interesting": interesting,
        "sample": sample,
    }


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


async def discover_subdomains_crtsh(session: aiohttp.ClientSession, domain: str) -> tuple[set[str], set[str]]:
    url = f"https://crt.sh/?q={quote('%.' + domain)}&output=json"
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    subs: set[str] = set()
    issuers: set[str] = set()
    try:
        async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=5.5)) as resp:
            if resp.status != 200:
                return subs, issuers
            raw = await resp.json(content_type=None)
            if not isinstance(raw, list):
                return subs, issuers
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
    except Exception:
        pass
    return subs, issuers


async def discover_subdomains_hackertarget(session: aiohttp.ClientSession, domain: str) -> set[str]:
    url = f"https://api.hackertarget.com/hostsearch/?q={quote(domain)}"
    try:
        async with session.get(url, headers={"User-Agent": USER_AGENT}, timeout=aiohttp.ClientTimeout(total=5)) as resp:
            if resp.status != 200:
                return set()
            text = await resp.text()
            return set(parse_hackertarget_subdomains(text, domain))
    except Exception:
        return set()


async def discover_subdomains_rapiddns(session: aiohttp.ClientSession, domain: str) -> set[str]:
    url = f"https://rapiddns.io/subdomain/{quote(domain)}?full=1"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
        "Accept": "text/html,*/*",
    }
    try:
        async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=5.5)) as resp:
            if resp.status != 200:
                return set()
            raw = await resp.content.read(250000)
            return set(parse_rapiddns_subdomains(raw.decode("utf-8", errors="ignore"), domain))
    except Exception:
        return set()


async def discover_subdomains_certspotter(session: aiohttp.ClientSession, domain: str) -> set[str]:
    url = f"https://api.certspotter.com/v1/issuances?domain={quote(domain)}&include_subdomains=true&expand=dns_names"
    try:
        async with session.get(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}, timeout=aiohttp.ClientTimeout(total=5)) as resp:
            if resp.status != 200:
                return set()
            data = await resp.json(content_type=None)
            return set(parse_certspotter_subdomains(data if isinstance(data, list) else [], domain))
    except Exception:
        return set()


async def probe_urlscan(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    """Query urlscan.io public search API (keyless, ~1.2s) for subdomains, URLs, and public IPs."""
    url = f"https://urlscan.io/api/v1/search/?q={quote('domain:' + domain)}&size=35"
    try:
        async with session.get(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}, timeout=aiohttp.ClientTimeout(total=5)) as resp:
            if resp.status != 200:
                return {"subdomains": [], "ips": [], "endpoints": []}
            data = await resp.json(content_type=None)
            return parse_urlscan_results(data if isinstance(data, dict) else {}, domain)
    except Exception:
        return {"subdomains": [], "ips": [], "endpoints": []}


async def discover_subdomains_multi(
    session: aiohttp.ClientSession, domain: str, urlscan_subs: list[str] | None = None
) -> dict[str, Any]:
    """Combine passive subdomains from RapidDNS, CertSpotter, HackerTarget, crt.sh, and urlscan.io."""
    (crt_subs, issuers), ht_subs, rd_subs, cs_subs = await asyncio.gather(
        discover_subdomains_crtsh(session, domain),
        discover_subdomains_hackertarget(session, domain),
        discover_subdomains_rapiddns(session, domain),
        discover_subdomains_certspotter(session, domain),
    )
    us_subs = set(urlscan_subs or [])
    sources_used = []
    if rd_subs:
        sources_used.append("rapiddns")
    if cs_subs:
        sources_used.append("certspotter")
    if ht_subs:
        sources_used.append("hackertarget")
    if crt_subs:
        sources_used.append("crt.sh")
    if us_subs:
        sources_used.append("urlscan")

    merged = sorted(crt_subs | ht_subs | rd_subs | cs_subs | us_subs)
    return {
        "count": len(merged),
        "subdomains": merged[:MAX_SUBDOMAINS],
        "truncated": len(merged) > MAX_SUBDOMAINS,
        "issuers": sorted(issuers)[:15],
        "sources": sources_used,
    }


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


async def probe_asn_ip(session: aiohttp.ClientSession, ip: str) -> dict[str, Any]:
    """Query keyless ASN / BGP / Org network metadata via RIPEstat + ipwho.is."""
    result: dict[str, Any] = {"ip": ip, "found": False}
    try:
        ripe_url = f"https://stat.ripe.net/data/network-info/data.json?resource={quote(ip)}"
        async with session.get(ripe_url, headers={"User-Agent": USER_AGENT}, timeout=aiohttp.ClientTimeout(total=5)) as resp:
            if resp.status == 200:
                d = (await resp.json(content_type=None)).get("data") or {}
                asns = d.get("asns") or []
                if asns:
                    result["asn"] = f"AS{asns[0]}"
                    result["found"] = True
                if d.get("prefix"):
                    result["prefix"] = d["prefix"]
                    result["found"] = True
    except Exception:
        pass

    try:
        whois_url = f"https://ipwho.is/{quote(ip)}"
        async with session.get(whois_url, headers={"User-Agent": USER_AGENT}, timeout=aiohttp.ClientTimeout(total=5)) as resp:
            if resp.status == 200:
                w = await resp.json(content_type=None)
                if isinstance(w, dict) and w.get("success"):
                    conn = w.get("connection") or {}
                    if not result.get("asn") and conn.get("asn"):
                        result["asn"] = f"AS{conn['asn']}"
                    result["org"] = conn.get("org") or conn.get("isp")
                    result["isp"] = conn.get("isp")
                    result["country"] = w.get("country")
                    result["country_code"] = w.get("country_code")
                    result["city"] = w.get("city")
                    result["found"] = True
    except Exception:
        pass

    return result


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


async def _probe_single_web_host(
    session: aiohttp.ClientSession,
    host: str,
    sem: asyncio.Semaphore,
    include_header_audit: bool = False,
) -> dict[str, Any] | None:
    """Probe a single host over HTTPS/HTTP, reading bounded HTML for title & tech fingerprinting."""
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
    async with sem:
        for scheme in ("https", "http"):
            url = f"{scheme}://{host}/"
            try:
                async with session.get(
                    url,
                    headers=headers,
                    allow_redirects=True,
                    ssl=False,
                    timeout=aiohttp.ClientTimeout(total=4.0, connect=2.2),
                ) as resp:
                    raw_bytes = await resp.content.read(MAX_BODY_BYTES)
                    body = raw_bytes.decode("utf-8", errors="ignore")
                    resp_headers = dict(resp.headers)
                    techs = detect_tech_stack(resp_headers, body)
                    title = extract_html_title(body)
                    entry: dict[str, Any] = {
                        "host": host,
                        "url": str(resp.url),
                        "status_code": resp.status,
                        "title": title,
                        "server": resp_headers.get("Server") or resp_headers.get("server"),
                        "content_type": (resp_headers.get("Content-Type") or "").split(";", 1)[0].strip() or None,
                        "technologies": techs,
                    }
                    if include_header_audit:
                        entry["audit"] = grade_security_headers(resp_headers)
                    return entry
            except Exception:
                continue
    return None


async def probe_http_headers(session: aiohttp.ClientSession, target: str) -> dict[str, Any]:
    """Fetch HTTP response over HTTPS/HTTP, grade security posture, and fingerprint tech stack."""
    sem = asyncio.Semaphore(1)
    probed = await _probe_single_web_host(session, target, sem, include_header_audit=True)
    if not probed:
        return {"available": False, "grade": "N/A", "score": 0, "present": {}, "missing": [], "technologies": []}
    audit = probed.pop("audit", {})
    audit.update({
        "available": True,
        "url": probed["url"],
        "status_code": probed["status_code"],
        "title": probed.get("title"),
        "technologies": probed.get("technologies") or [],
    })
    return audit


async def probe_live_subdomains(
    session: aiohttp.ClientSession,
    root_target: str,
    root_http: dict[str, Any],
    subdomains: list[str],
    max_hosts: int = MAX_LIVE_WEB_PROBES,
) -> list[dict[str, Any]]:
    """Concurrently probe up to max_hosts subdomains to find live web apps, titles & tech stacks."""
    live: list[dict[str, Any]] = []
    if root_http.get("available"):
        live.append({
            "host": root_target,
            "url": root_http.get("url") or f"https://{root_target}/",
            "status_code": root_http.get("status_code"),
            "title": root_http.get("title"),
            "server": root_http.get("server"),
            "technologies": root_http.get("technologies") or [],
            "is_root": True,
        })

    # Prioritize interesting/common app subdomains first
    priority_prefixes = ("www.", "api.", "app.", "portal.", "admin.", "auth.", "login.", "dev.", "staging.", "docs.", "status.", "blog.", "mail.", "vpn.", "git.")
    prioritized = sorted(
        [s for s in subdomains if s != root_target],
        key=lambda s: (0 if any(s.startswith(p) for p in priority_prefixes) else 1, len(s), s),
    )[:max_hosts]

    if prioritized:
        sem = asyncio.Semaphore(6)
        results = await asyncio.gather(*(_probe_single_web_host(session, h, sem) for h in prioritized))
        for item in results:
            if item:
                live.append(item)

    live.sort(key=lambda x: (0 if x.get("is_root") else 1, 0 if (x.get("status_code") or 999) < 400 else 1, x["host"]))
    return live


async def probe_web_disclosures(session: aiohttp.ClientSession, target: str) -> dict[str, Any]:
    """Fetch robots.txt Disallow paths and /.well-known/security.txt contact info."""
    robots_paths: list[str] = []
    security_txt_present = False
    headers = {"User-Agent": USER_AGENT}

    async def _fetch_text(path: str) -> str | None:
        for scheme in ("https", "http"):
            try:
                async with session.get(
                    f"{scheme}://{target}{path}",
                    headers=headers,
                    allow_redirects=True,
                    timeout=aiohttp.ClientTimeout(total=4, connect=2),
                ) as resp:
                    if resp.status == 200:
                        ct = (resp.headers.get("Content-Type") or "").lower()
                        if "text/html" not in ct:
                            raw = await resp.content.read(16384)
                            return raw.decode("utf-8", errors="ignore")
            except Exception:
                continue
        return None

    robots_txt, sec_txt = await asyncio.gather(
        _fetch_text("/robots.txt"),
        _fetch_text("/.well-known/security.txt"),
    )
    if robots_txt:
        robots_paths = parse_robots_disallow(robots_txt)
    if sec_txt and ("contact:" in sec_txt.lower() or "policy:" in sec_txt.lower()):
        security_txt_present = True

    return {
        "robots_disallow": robots_paths,
        "has_security_txt": security_txt_present,
    }


async def probe_wayback_endpoints(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    """Query Internet Archive Wayback Machine CDX API for historical endpoints (keyless)."""
    url = (
        f"https://web.archive.org/cdx/search/cdx?url={quote(domain + '/*')}"
        "&output=json&fl=original,statuscode,mimetype&collapse=urlkey&limit=60&filter=statuscode:200"
    )
    try:
        async with session.get(url, headers={"User-Agent": USER_AGENT}, timeout=aiohttp.ClientTimeout(total=4.5)) as resp:
            if resp.status != 200:
                return {"total_seen": 0, "interesting": [], "sample": []}
            rows = await resp.json(content_type=None)
            if not isinstance(rows, list):
                return {"total_seen": 0, "interesting": [], "sample": []}
            return classify_interesting_wayback_urls(rows)
    except Exception:
        return {"total_seen": 0, "interesting": [], "sample": []}


async def recon_target_async(target: str, timeout: float = 18.0) -> dict[str, Any]:
    """Run full keyless domain/IP attack-surface reconnaissance concurrently."""
    clean_target, target_type = normalize_target(target)
    started = time.perf_counter()

    client_timeout = aiohttp.ClientTimeout(total=timeout, connect=5.0)
    async with aiohttp.ClientSession(timeout=client_timeout) as session:
        urlscan_info: dict[str, Any] = {"subdomains": [], "ips": [], "endpoints": []}
        if target_type == "domain":
            dns_info, ct_info, urlscan_info, rdap_info, tls_info, http_info, disclosures, wayback_info = await asyncio.gather(
                enumerate_dns(session, clean_target),
                discover_subdomains_multi(session, clean_target),
                probe_urlscan(session, clean_target),
                probe_rdap(session, clean_target, "domain"),
                asyncio.to_thread(inspect_tls_sync, clean_target),
                probe_http_headers(session, clean_target),
                probe_web_disclosures(session, clean_target),
                probe_wayback_endpoints(session, clean_target),
            )
            if urlscan_info.get("subdomains"):
                merged_subs = sorted(set(ct_info.get("subdomains") or []) | set(urlscan_info["subdomains"]))
                ct_info["subdomains"] = merged_subs[:MAX_SUBDOMAINS]
                ct_info["count"] = max(ct_info.get("count", 0), len(merged_subs))
                if "urlscan" not in (ct_info.get("sources") or []):
                    ct_info.setdefault("sources", []).append("urlscan")
            ips_to_enrich = list(dns_info.get("ipv4") or [])[:MAX_INTERNETDB_IPS]

            # Fallback when apex has no A record (e.g. gov.in or bare corporate zones):
            # resolve www.<domain> / top subdomains or use verified public IPs from urlscan.io
            if not ips_to_enrich:
                cand_hosts = [f"www.{clean_target}"] + (ct_info.get("subdomains") or [])[:4]
                fallback_res = await asyncio.gather(*(_doh_query(session, h, "A") for h in cand_hosts))
                fallback_ips: list[str] = []
                for vals, _ in fallback_res:
                    for cand in vals:
                        try:
                            ip_obj = ipaddress.ip_address(cand)
                            if ip_obj.version == 4 and ip_obj.is_global and str(ip_obj) not in fallback_ips:
                                fallback_ips.append(str(ip_obj))
                        except ValueError:
                            continue
                for uip in urlscan_info.get("ips") or []:
                    if uip not in fallback_ips:
                        fallback_ips.append(uip)
                ips_to_enrich = fallback_ips[:MAX_INTERNETDB_IPS]
                if ips_to_enrich:
                    dns_info["ipv4"] = ips_to_enrich
                    dns_info["fallback_resolved"] = True

            # Merge urlscan observed endpoints into wayback/endpoints summary
            if urlscan_info.get("endpoints"):
                seen_ep = {e["url"] for e in (wayback_info.get("interesting") or []) + (wayback_info.get("sample") or [])}
                extra_int = list(wayback_info.get("interesting") or [])
                extra_smp = list(wayback_info.get("sample") or [])
                for ep in urlscan_info["endpoints"]:
                    if ep["url"] in seen_ep:
                        continue
                    seen_ep.add(ep["url"])
                    if INTERESTING_PATH_RE.search(urlparse(ep["url"]).path or ""):
                        extra_int.append(ep)
                    elif len(extra_smp) < 15:
                        extra_smp.append(ep)
                wayback_info = {
                    "total_seen": max(wayback_info.get("total_seen", 0), len(seen_ep)),
                    "interesting": extra_int[:30],
                    "sample": extra_smp[:15],
                }
        else:
            dns_info = {
                "records": {},
                "ipv4": [clean_target] if ":" not in clean_target else [],
                "ipv6": [clean_target] if ":" in clean_target else [],
                "dnssec": False,
                "email_security": {},
            }
            ct_info = {"count": 0, "subdomains": [], "issuers": [], "sources": []}
            rdap_info, http_info, disclosures = await asyncio.gather(
                probe_rdap(session, clean_target, "ip"),
                probe_http_headers(session, clean_target),
                probe_web_disclosures(session, clean_target),
            )
            tls_info = {"available": False}
            wayback_info = {"total_seen": 0, "interesting": [], "sample": []}
            ips_to_enrich = [clean_target] if ":" not in clean_target else []

        # Second wave: InternetDB + ASN/BGP + live subdomain HTTP probing in parallel
        wave2_tasks = [
            probe_live_subdomains(session, clean_target, http_info, ct_info.get("subdomains") or []),
            asyncio.gather(*(probe_internetdb_ip(session, ip) for ip in ips_to_enrich)) if ips_to_enrich else asyncio.sleep(0, result=[]),
            asyncio.gather(*(probe_asn_ip(session, ip) for ip in ips_to_enrich[:3])) if ips_to_enrich else asyncio.sleep(0, result=[]),
        ]
        live_hosts, internetdb_raw, asn_raw = await asyncio.gather(*wave2_tasks)
        internetdb_results = list(internetdb_raw)
        asn_results = [a for a in asn_raw if isinstance(a, dict) and a.get("found")]

    all_ports = sorted({p for item in internetdb_results for p in item.get("ports") or []})
    all_cves = sorted({c for item in internetdb_results for c in item.get("cves") or []})
    all_cpes = sorted({c for item in internetdb_results for c in item.get("cpes") or []})
    all_tags = sorted({t for item in internetdb_results for t in item.get("tags") or []})
    all_hostnames = sorted({h for item in internetdb_results for h in item.get("hostnames") or []})
    all_techs = sorted({t for h in live_hosts for t in (h.get("technologies") or [])})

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
        "asn": asn_results,
        "internetdb": internetdb_results,
        "tls": tls_info,
        "http_headers": http_info,
        "live_hosts": live_hosts,
        "disclosures": disclosures,
        "wayback": wayback_info,
        "summary": {
            "resolved_ips": dns_info.get("ipv4", []) + dns_info.get("ipv6", []),
            "open_ports": all_ports,
            "cves": all_cves,
            "cpes": all_cpes[:20],
            "tags": all_tags,
            "hostnames": all_hostnames[:20],
            "subdomains_count": ct_info.get("count", 0),
            "live_hosts_count": len(live_hosts),
            "technologies": all_techs,
            "http_security_grade": http_info.get("grade", "N/A"),
            "dnssec": dns_info.get("dnssec", False),
            "asn_org": asn_results[0].get("org") if asn_results else None,
            "asn_number": asn_results[0].get("asn") if asn_results else None,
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
