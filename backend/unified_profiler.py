"""
ShadowHorn Unified Target Profiler & Correlation Engine
Single-entry investigation pipeline that accepts any target (username, email,
domain, or public IP), chains keyless OSINT + attack-surface + threat-intel
engines AND automatically activates any user-configured API keys (GitHub,
VirusTotal, Shodan, AbuseIPDB, AlienVault OTX, OpenRouter), correlates all
discovered entities into a single scored dossier, and persists it to MongoDB.
"""

from __future__ import annotations

import asyncio
import datetime
import html
import re
import time
import uuid
from typing import Any
from urllib.parse import urlparse

import requests

from domain_recon import normalize_target, recon_target_async
from email_osint import analyze_email_async, validate_email
from graph_pivot import (
    build_cti_pivot_graph,
    build_domain_pivot_graph,
    build_email_pivot_graph,
    build_username_pivot_graph,
)
from threat_intel import detect_ioc_type, lookup_ioc, refang
from username_hunter import hunt_username_async, validate_username

GENERIC_HOST_SKIP = {
    "github.com",
    "twitter.com",
    "x.com",
    "reddit.com",
    "linkedin.com",
    "instagram.com",
    "facebook.com",
    "youtube.com",
    "medium.com",
    "t.me",
    "discord.gg",
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "protonmail.com",
    "proton.me",
    "icloud.com",
}


def _now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def detect_profile_target(raw: str) -> tuple[str, str]:
    """Classify input into (clean_value, kind) where kind is username|email|domain|ip."""
    val = refang(raw or "").strip()
    if not val:
        raise ValueError("Target is required")

    if "@" in val and " " not in val and not val.startswith("@"):
        return validate_email(val), "email"

    # Try domain / IP normalization first (only when it looks like a URL, IP, or dotted domain)
    if "://" in val or "." in val or ":" in val:
        try:
            clean, ttype = normalize_target(val)
            return clean, ttype
        except ValueError:
            if "://" in val:
                raise

    return validate_username(val), "username"


def _extract_custom_domain(url_or_host: str) -> str | None:
    raw = (url_or_host or "").strip()
    if not raw:
        return None
    host = (urlparse(raw).hostname if "://" in raw else raw).strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or "." not in host or host in GENERIC_HOST_SKIP:
        return None
    try:
        clean, ttype = normalize_target(host)
        return clean if ttype == "domain" else None
    except ValueError:
        return None


def compute_unified_correlation(
    target: str,
    target_type: str,
    username_report: dict[str, Any] | None = None,
    email_reports: list[dict[str, Any]] | None = None,
    domain_reports: list[dict[str, Any]] | None = None,
    cti_reports: list[dict[str, Any]] | None = None,
    api_keys: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministically correlate entities, compute risk score, findings, and recommendations."""
    keys = api_keys or {}
    email_reports = email_reports or []
    domain_reports = domain_reports or []
    cti_reports = cti_reports or []

    handles: set[str] = set()
    names: list[str] = []
    locations: list[str] = []
    emails: set[str] = set()
    domains: set[str] = set()
    ips: set[str] = set()
    ports: set[int] = set()
    cves: set[str] = set()
    kev_cves: list[str] = []
    technologies: set[str] = set()
    breaches: set[str] = set()
    stealer_hits = 0
    accounts: list[dict[str, Any]] = []
    asns: list[dict[str, Any]] = []
    live_hosts: list[dict[str, Any]] = []

    if target_type == "username":
        handles.add(target)
    elif target_type == "email":
        emails.add(target)
    elif target_type == "domain":
        domains.add(target)
    elif target_type == "ip":
        ips.add(target)

    # Aggregate Username Hunter
    if username_report:
        if username_report.get("username"):
            handles.add(username_report["username"])
        for p in username_report.get("found_profiles") or []:
            accounts.append({
                "site": p.get("site"),
                "category": p.get("category"),
                "url": p.get("url"),
                "verification": p.get("verification"),
                "display_name": (p.get("metadata") or {}).get("display_name"),
                "bio": (p.get("metadata") or {}).get("bio"),
            })
        piv = username_report.get("pivots") or {}
        for em in piv.get("emails") or []:
            emails.add(em)
        for nm in piv.get("names") or []:
            if nm not in names:
                names.append(nm)
        for loc in piv.get("locations") or []:
            if loc not in locations:
                locations.append(loc)
        for ws in piv.get("websites") or []:
            d = _extract_custom_domain(ws)
            if d:
                domains.add(d)

    # Aggregate Email Intel
    weak_mail_domains: list[str] = []
    for er in email_reports:
        if er.get("email"):
            emails.add(er["email"])
        di = er.get("domain_info") or {}
        if di.get("domain") and di.get("domain_type") == "custom_or_corporate":
            domains.add(di["domain"])
        ds = er.get("dns_security") or {}
        if di.get("domain") and (not ds.get("has_spf") or ds.get("dmarc_policy") not in ("reject", "quarantine")):
            weak_mail_domains.append(di["domain"])
        grav = er.get("gravatar") or {}
        if grav.get("found"):
            if grav.get("display_name") and grav["display_name"] not in names:
                names.append(grav["display_name"])
            if grav.get("location") and grav["location"] not in locations:
                locations.append(grav["location"])
        for acc in (er.get("github") or {}).get("accounts") or []:
            if acc.get("username"):
                handles.add(acc["username"])
        for alt in (er.get("pgp") or {}).get("alternate_emails") or []:
            emails.add(alt)
        for b in (er.get("breaches") or {}).get("breaches") or []:
            bname = b.get("name") if isinstance(b, dict) else str(b)
            if bname:
                breaches.add(bname)
        hr = er.get("hudsonrock") or {}
        if hr.get("compromised"):
            stealer_hits += int(hr.get("stealers_count") or 1)

    # Aggregate Domain / Infra Recon
    weak_http_domains: list[str] = []
    subdomains_total = 0
    for dr in domain_reports:
        if dr.get("target_type") == "domain" and dr.get("target"):
            domains.add(dr["target"])
        s = dr.get("summary") or {}
        for ip in s.get("resolved_ips") or []:
            ips.add(ip)
        for pt in s.get("open_ports") or []:
            ports.add(int(pt))
        for cve in s.get("cves") or []:
            cves.add(cve)
        for tech in s.get("technologies") or []:
            technologies.add(tech)
        subdomains_total += int(s.get("subdomains_count") or 0)
        if s.get("http_security_grade") in ("D", "F"):
            weak_http_domains.append(dr.get("target") or "")
        for a in dr.get("asn") or []:
            if a.get("asn") and not any(x.get("ip") == a.get("ip") for x in asns):
                asns.append(a)
        for lh in (dr.get("live_hosts") or [])[:12]:
            if not any(x.get("host") == lh.get("host") for x in live_hosts):
                live_hosts.append(lh)

    # Aggregate CTI Lookups
    max_cti_score = 0
    for cr in cti_reports:
        ts = cr.get("threat_score") or {}
        sc = int(ts.get("score") or 0)
        if sc > max_cti_score:
            max_cti_score = sc
        sources = cr.get("sources") or {}
        if (sources.get("cisa_kev") or {}).get("in_kev"):
            kev_cves.append(cr.get("ioc") or "")
        idb = sources.get("internetdb") or {}
        for pt in idb.get("ports") or []:
            ports.add(int(pt))
        for cve in idb.get("vulns") or []:
            cves.add(cve)

    # Risk Scoring & Explainable Factors
    risk_score = 0
    risk_factors: list[dict[str, Any]] = []
    recommendations: list[str] = []

    if stealer_hits > 0:
        risk_score += 40
        risk_factors.append({
            "severity": "critical",
            "title": f"Info-Stealer Credential Exposure ({stealer_hits} infection log(s))",
            "detail": "HudsonRock telemetry indicates credentials linked to an investigated email appeared in stealer logs.",
        })
        recommendations.append("Immediately rotate all passwords, revoke active sessions/tokens, and enforce phishing-resistant MFA.")

    if kev_cves:
        risk_score += 35
        risk_factors.append({
            "severity": "critical",
            "title": f"Actively Exploited CISA KEV Vulnerabilities ({len(kev_cves)})",
            "detail": f"Confirmed in CISA Known Exploited Vulnerabilities catalog: {', '.join(kev_cves[:5])}.",
        })
        recommendations.append(f"Patch or mitigate CISA KEV vulnerabilities immediately ({', '.join(kev_cves[:4])}).")

    if len(cves) > 0:
        pts = min(25, 10 + len(cves) // 4)
        risk_score += pts
        risk_factors.append({
            "severity": "high" if len(cves) >= 5 else "medium",
            "title": f"{len(cves)} Associated CVE(s) Detected on Exposed Infrastructure",
            "detail": f"Sample CVEs: {', '.join(sorted(cves)[:6])}.",
        })
        recommendations.append("Audit exposed service versions against vendor advisories and restrict unnecessary public ports.")

    if len(breaches) > 0:
        pts = min(25, 8 + len(breaches) * 4)
        risk_score += pts
        risk_factors.append({
            "severity": "high" if len(breaches) >= 3 else "medium",
            "title": f"Public Data Breach Exposure ({len(breaches)} breach(es))",
            "detail": f"Observed in: {', '.join(sorted(breaches)[:8])}.",
        })
        recommendations.append("Audit credential reuse across accounts linked to exposed email addresses.")

    risky_ports = sorted(p for p in ports if p in (21, 22, 23, 25, 445, 1433, 3306, 3389, 5432, 6379, 9200, 27017))
    if risky_ports:
        risk_score += 12
        risk_factors.append({
            "severity": "medium",
            "title": f"Administrative / Sensitive Services Exposed ({', '.join(str(p) for p in risky_ports)})",
            "detail": "Direct internet exposure of remote-access or database ports expands brute-force and exploit surface.",
        })
        recommendations.append(f"Place administrative ports ({', '.join(str(p) for p in risky_ports)}) behind VPN, firewall allowlists, or zero-trust tunnels.")

    if weak_http_domains:
        risk_score += 8
        risk_factors.append({
            "severity": "low",
            "title": f"Weak HTTP Security Headers on {', '.join(weak_http_domains[:3])}",
            "detail": "Missing HSTS, CSP, or anti-clickjacking headers graded D/F.",
        })
        recommendations.append("Enable HSTS, Content-Security-Policy, X-Content-Type-Options, and X-Frame-Options headers.")

    if weak_mail_domains:
        risk_score += 7
        risk_factors.append({
            "severity": "low",
            "title": f"Email Spoofing Posture Needs Hardening ({', '.join(sorted(set(weak_mail_domains))[:3])})",
            "detail": "SPF or strict DMARC (quarantine/reject) is not enforced.",
        })
        recommendations.append("Publish SPF and enforce DMARC policy (p=quarantine or p=reject) to block domain spoofing.")

    if len(accounts) >= 12:
        risk_score += 8
        risk_factors.append({
            "severity": "info",
            "title": f"Broad Public Digital Footprint ({len(accounts)} accounts across platforms)",
            "detail": "Large public handle reuse enables cross-platform attribution and social engineering.",
        })
        recommendations.append("Review unused public accounts and remove sensitive personal/corporate metadata from bios.")

    if max_cti_score > risk_score:
        risk_score = max_cti_score

    risk_score = min(100, risk_score)
    if risk_score >= 75:
        risk_level = "CRITICAL"
    elif risk_score >= 50:
        risk_level = "HIGH"
    elif risk_score >= 25:
        risk_level = "MEDIUM"
    elif risk_score >= 10:
        risk_level = "LOW"
    else:
        risk_level = "CLEAN"

    if not recommendations:
        recommendations.append("No high-risk exposures observed in public telemetry; continue periodic attack-surface monitoring.")

    # Track Keyless vs API-Key-Enriched sources clearly
    keyless_sources = ["Username Hunter (126+ sites)", "DoH DNS", "RDAP", "RIPEstat/ipwho.is ASN", "Shodan InternetDB", "urlscan.io", "CertSpotter", "RapidDNS", "HackerTarget", "XposedOrNot", "HudsonRock", "OpenPGP", "CISA KEV", "FIRST EPSS", "NVD"]
    api_enriched_sources = []
    for k, label in [
        ("github", "GitHub Token"),
        ("virusTotal", "VirusTotal API"),
        ("shodan", "Shodan Full API"),
        ("abuseIPDB", "AbuseIPDB API"),
        ("alienVaultOTX", "AlienVault OTX API"),
        ("openRouter", "OpenRouter AI"),
        ("breachDirectory", "BreachDirectory API"),
    ]:
        if str(keys.get(k) or "").strip():
            api_enriched_sources.append(label)

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_factors": risk_factors,
        "recommendations": recommendations,
        "entities": {
            "handles": sorted(handles),
            "names": names[:15],
            "locations": locations[:12],
            "emails": sorted(emails),
            "domains": sorted(domains),
            "ips": sorted(ips),
            "open_ports": sorted(ports),
            "cves": sorted(cves)[:50],
            "cves_total": len(cves),
            "kev_cves": sorted(set(kev_cves)),
            "technologies": sorted(technologies),
            "breaches": sorted(breaches),
            "stealer_infections": stealer_hits,
            "subdomains_total": subdomains_total,
            "accounts_total": len(accounts),
        },
        "accounts": accounts[:60],
        "asns": asns[:10],
        "live_hosts": live_hosts[:20],
        "sources_mode": {
            "mode": "hybrid_api_enriched" if api_enriched_sources else "keyless_only",
            "keyless_active": keyless_sources,
            "api_keys_active": api_enriched_sources,
        },
    }


def _optional_ai_brief(target: str, target_type: str, correlation: dict[str, Any], openrouter_key: str) -> str | None:
    """Optionally generate a concise executive analyst assessment via OpenRouter if key is set."""
    if not openrouter_key or not openrouter_key.strip():
        return None
    ent = correlation.get("entities") or {}
    facts = (
        f"Target: {target} ({target_type})\n"
        f"Risk: {correlation['risk_level']} ({correlation['risk_score']}/100)\n"
        f"Handles: {ent.get('handles', [])[:8]}\n"
        f"Emails: {ent.get('emails', [])[:8]}\n"
        f"Domains: {ent.get('domains', [])[:8]}\n"
        f"IPs: {ent.get('ips', [])[:8]}\n"
        f"Open Ports: {ent.get('open_ports', [])[:15]}\n"
        f"Technologies: {ent.get('technologies', [])[:12]}\n"
        f"Breaches: {ent.get('breaches', [])[:8]}, Stealers: {ent.get('stealer_infections', 0)}\n"
        f"CVEs: {ent.get('cves_total', 0)} (KEV: {ent.get('kev_cves', [])})\n"
        f"Key Risk Factors: {[f['title'] for f in correlation.get('risk_factors', [])]}"
    )
    try:
        resp = requests.post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {openrouter_key.strip()}",
                "Content-Type": "application/json",
            },
            json={
                "model": "openai/gpt-4o-mini",
                "messages": [
                    {
                        "role": "system",
                        "content": "You are a senior cyber threat intelligence analyst. Write a concise 3-4 sentence executive assessment based strictly on the verified telemetry provided. No fluff, no invented facts.",
                    },
                    {"role": "user", "content": facts},
                ],
                "max_tokens": 260,
                "temperature": 0.2,
            },
            timeout=12,
        )
        if resp.status_code == 200:
            data = resp.json()
            text = (((data.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
            return text or None
    except Exception:
        pass
    return None


def _build_unified_graph(
    target: str,
    target_type: str,
    username_report: dict[str, Any] | None,
    email_reports: list[dict[str, Any]],
    domain_reports: list[dict[str, Any]],
    cti_reports: list[dict[str, Any]],
) -> dict[str, Any]:
    """Assemble all correlated stages into one deduplicated Cytoscape graph."""
    root_id = f"profile-root-{re.sub(r'[^a-z0-9]+', '-', target.lower()).strip('-')}"
    root_type = "username" if target_type == "username" else ("email" if target_type == "email" else "threat_intel")
    root_node: dict[str, Any] = {
        "id": root_id,
        "label": f"@{target}" if target_type == "username" else target,
        "type": root_type,
        "fullIoc": target,
        "isRoot": True,
    }
    if target_type in ("domain", "ip"):
        root_node["ioc_type"] = target_type

    nodes_by_id: dict[str, dict[str, Any]] = {root_id: root_node}
    edges_by_id: dict[str, dict[str, Any]] = {}

    def merge(g: dict[str, Any]) -> None:
        for n in g.get("nodes") or []:
            nodes_by_id.setdefault(n["id"], n)
        for e in g.get("edges") or []:
            edges_by_id.setdefault(e["id"], e)

    if username_report:
        merge(build_username_pivot_graph(root_id, username_report, max_profiles=20))

    for er in email_reports:
        em = er.get("email") or ""
        src_id = root_id if target_type == "email" and em == target else next(
            (nid for nid, nd in nodes_by_id.items() if (nd.get("fullIoc") or nd.get("label")) == em),
            root_id,
        )
        merge(build_email_pivot_graph(src_id, er))

    for dr in domain_reports:
        dom = dr.get("target") or ""
        src_id = root_id if target_type in ("domain", "ip") and dom == target else next(
            (nid for nid, nd in nodes_by_id.items() if (nd.get("fullIoc") or nd.get("label")) == dom),
            root_id,
        )
        merge(build_domain_pivot_graph(src_id, dr))

    for cr in cti_reports:
        ioc = cr.get("ioc") or ""
        src_id = next(
            (nid for nid, nd in nodes_by_id.items() if (nd.get("fullIoc") or nd.get("label")) == ioc),
            root_id,
        )
        merge(build_cti_pivot_graph(src_id, cr))

    return {
        "nodes": list(nodes_by_id.values()),
        "edges": list(edges_by_id.values()),
    }


async def run_unified_profile_async(
    target: str,
    secondary_hint: str = "",
    api_keys: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute end-to-end unified profiling, chaining, correlation, and graph construction."""
    clean_target, target_type = detect_profile_target(target)
    keys = api_keys or {}
    gh_token = str(keys.get("github") or "").strip()
    started = time.perf_counter()

    username_report: dict[str, Any] | None = None
    email_reports: list[dict[str, Any]] = []
    domain_reports: list[dict[str, Any]] = []
    cti_reports: list[dict[str, Any]] = []
    stages: list[dict[str, str]] = []

    # Optional secondary clue (e.g. user gave handle + email or domain together)
    extra_emails: list[str] = []
    extra_domains: list[str] = []
    extra_handles: list[str] = []
    if secondary_hint and secondary_hint.strip():
        try:
            sv, sk = detect_profile_target(secondary_hint)
            if sk == "email":
                extra_emails.append(sv)
            elif sk in ("domain", "ip"):
                extra_domains.append(sv)
            elif sk == "username":
                extra_handles.append(sv)
        except ValueError:
            pass

    # Stage 1: Primary Collection
    if target_type == "username":
        username_report = await hunt_username_async(clean_target)
        stages.append({
            "stage": "Username Footprinting",
            "target": clean_target,
            "summary": f"{username_report['total_found']}/{username_report['total_checked']} accounts found",
        })
        piv = username_report.get("pivots") or {}
        for em in (piv.get("emails") or [])[:2]:
            if em not in extra_emails:
                extra_emails.append(em)
        for ws in (piv.get("websites") or [])[:4]:
            d = _extract_custom_domain(ws)
            if d and d not in extra_domains:
                extra_domains.append(d)

    elif target_type == "email":
        er = await analyze_email_async(clean_target, github_token=gh_token)
        email_reports.append(er)
        stages.append({
            "stage": "Email Intelligence",
            "target": clean_target,
            "summary": f"Risk {er['risk_level']} ({er['risk_score']}/100), {er['breaches']['breach_count']} breaches",
        })
        di = er.get("domain_info") or {}
        if di.get("domain") and di.get("domain_type") == "custom_or_corporate":
            extra_domains.append(di["domain"])
        gh_accs = (er.get("github") or {}).get("accounts") or []
        if gh_accs and gh_accs[0].get("username"):
            extra_handles.append(gh_accs[0]["username"])

    else:  # domain or ip
        dr = await recon_target_async(clean_target)
        domain_reports.append(dr)
        s = dr.get("summary") or {}
        stages.append({
            "stage": "Attack-Surface Recon",
            "target": clean_target,
            "summary": f"{len(s.get('resolved_ips') or [])} IPs, {len(s.get('open_ports') or [])} ports, {len(s.get('cves') or [])} CVEs, {s.get('live_hosts_count', 0)} live web",
        })

    # Stage 2: Automatic Cross-Domain Chaining (concurrent)
    chain_tasks: list[tuple[str, str, Any]] = []
    if username_report is None and extra_handles:
        h = extra_handles[0]
        chain_tasks.append(("username", h, hunt_username_async(h)))
    for em in extra_emails[:2]:
        if not any(x.get("email") == em for x in email_reports):
            chain_tasks.append(("email", em, analyze_email_async(em, github_token=gh_token)))
    for dom in extra_domains[:2]:
        if not any(x.get("target") == dom for x in domain_reports):
            chain_tasks.append(("domain", dom, recon_target_async(dom)))

    if chain_tasks:
        chain_results = await asyncio.gather(*(t[2] for t in chain_tasks), return_exceptions=True)
        for (kind, val, _), res in zip(chain_tasks, chain_results):
            if isinstance(res, Exception) or not isinstance(res, dict):
                continue
            if kind == "username":
                username_report = res
                stages.append({"stage": "Pivoted Username Hunt", "target": val, "summary": f"{res['total_found']}/{res['total_checked']} accounts"})
            elif kind == "email":
                email_reports.append(res)
                stages.append({"stage": "Pivoted Email Intel", "target": val, "summary": f"Risk {res['risk_level']} ({res['risk_score']}/100)"})
            elif kind == "domain":
                domain_reports.append(res)
                s = res.get("summary") or {}
                stages.append({"stage": "Pivoted Infrastructure Recon", "target": val, "summary": f"{len(s.get('open_ports') or [])} ports, {len(s.get('cves') or [])} CVEs, {s.get('live_hosts_count', 0)} live web"})

    # Stage 3: Threat Intelligence Enrichment (activates user API keys + keyless KEV/EPSS/InternetDB)
    iocs_to_enrich: list[str] = []
    if target_type in ("domain", "ip") and detect_ioc_type(clean_target) != "unknown":
        iocs_to_enrich.append(clean_target)
    for dr in domain_reports:
        for ip in (dr.get("summary") or {}).get("resolved_ips") or []:
            if ip not in iocs_to_enrich and ":" not in ip:
                iocs_to_enrich.append(ip)
                break
        for cve in (dr.get("summary") or {}).get("cves") or []:
            if cve not in iocs_to_enrich:
                iocs_to_enrich.append(cve)
                if len(iocs_to_enrich) >= 3:
                    break

    if iocs_to_enrich:
        cti_res_list = await asyncio.gather(
            *(asyncio.to_thread(lookup_ioc, ioc, keys) for ioc in iocs_to_enrich[:3]),
            return_exceptions=True,
        )
        for ioc, cres in zip(iocs_to_enrich[:3], cti_res_list):
            if isinstance(cres, dict) and not cres.get("error"):
                cti_reports.append(cres)
                ts = cres.get("threat_score") or {}
                stages.append({
                    "stage": "Threat Intel Enrichment",
                    "target": ioc,
                    "summary": f"Score {ts.get('score', 0)}/100 ({ts.get('severity', 'unknown')})",
                })

    # Stage 4: Correlation + Optional AI Executive Assessment + Unified Graph
    correlation = compute_unified_correlation(
        target=clean_target,
        target_type=target_type,
        username_report=username_report,
        email_reports=email_reports,
        domain_reports=domain_reports,
        cti_reports=cti_reports,
        api_keys=keys,
    )

    ai_assessment = await asyncio.to_thread(
        _optional_ai_brief, clean_target, target_type, correlation, str(keys.get("openRouter") or "")
    )

    graph = _build_unified_graph(
        clean_target, target_type, username_report, email_reports, domain_reports, cti_reports
    )

    now = _now_iso()
    return {
        "id": f"prof_{uuid.uuid4().hex[:10]}",
        "target": clean_target,
        "target_type": target_type,
        "secondary_hint": secondary_hint.strip() if secondary_hint else "",
        "created_at": now,
        "elapsed_seconds": round(time.perf_counter() - started, 2),
        "stages": stages,
        "correlation": correlation,
        "ai_assessment": ai_assessment,
        "graph": {
            "nodes": graph["nodes"],
            "edges": graph["edges"],
            "node_count": len(graph["nodes"]),
            "edge_count": len(graph["edges"]),
        },
        "raw_modules": {
            "username": username_report,
            "emails": email_reports,
            "domains": domain_reports,
            "cti": cti_reports,
        },
    }


def render_profile_html(profile: dict[str, Any]) -> str:
    """Render an XSS-safe standalone HTML (print-to-PDF) executive dossier for a Unified Profile."""
    esc = lambda v: html.escape(str(v or ""), quote=True)
    corr = profile.get("correlation") or {}
    ent = corr.get("entities") or {}
    target = esc(profile.get("target"))
    ttype = esc(profile.get("target_type")).upper()
    risk_level = esc(corr.get("risk_level") or "CLEAN")
    risk_score = int(corr.get("risk_score") or 0)
    created = esc(profile.get("created_at") or "")
    src_mode = corr.get("sources_mode") or {}
    api_active = src_mode.get("api_keys_active") or []

    factors_html = "".join(
        f"<li><strong>[{esc(f.get('severity')).upper()}] {esc(f.get('title'))}</strong> — {esc(f.get('detail'))}</li>"
        for f in (corr.get("risk_factors") or [])
    ) or "<li>No elevated risk factors detected in public telemetry.</li>"

    recs_html = "".join(f"<li>{esc(r)}</li>" for r in (corr.get("recommendations") or []))

    ai_html = (
        f"<section><h2>AI Analyst Assessment</h2><p class='prose'>{esc(profile['ai_assessment'])}</p></section>"
        if profile.get("ai_assessment")
        else ""
    )

    acc_rows = "".join(
        f"<tr><td class='mono'>{esc(a.get('site'))}</td><td>{esc(a.get('category'))}</td>"
        f"<td>{esc(a.get('display_name') or '—')}</td>"
        f"<td class='mono'>{esc((a.get('url') or '')[:70])}</td></tr>"
        for a in (corr.get("accounts") or [])[:40]
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>ShadowHorn Target Dossier — {target}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Inter', sans-serif; color: #18181b; margin: 0; padding: 36px 24px; line-height: 1.5; }}
  .container {{ max-width: 960px; margin: 0 auto; }}
  .toolbar {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #e4e4e7; padding-bottom: 12px; margin-bottom: 20px; }}
  .print-btn {{ background: #18181b; color: #fff; border: 0; border-radius: 6px; padding: 7px 14px; font-size: 13px; cursor: pointer; }}
  h1 {{ font-size: 24px; margin: 0 0 6px; }}
  h2 {{ font-size: 15px; margin: 24px 0 8px; padding-bottom: 6px; border-bottom: 1px solid #e4e4e7; }}
  .meta {{ font-size: 12px; color: #71717a; margin-bottom: 16px; }}
  .stats {{ display: grid; grid-template-columns: repeat(5, 1fr); border: 1px solid #e4e4e7; border-radius: 8px; margin-bottom: 20px; }}
  .stat {{ padding: 10px 12px; border-right: 1px solid #e4e4e7; }}
  .stat:last-child {{ border-right: 0; }}
  .stat-label {{ font-size: 11px; color: #71717a; }}
  .stat-val {{ font-size: 18px; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ text-align: left; padding: 7px 9px; border-bottom: 1px solid #e4e4e7; }}
  th {{ font-size: 11px; color: #71717a; background: #fafafa; }}
  .mono {{ font-family: ui-monospace, monospace; font-size: 11.5px; word-break: break-all; }}
  .prose {{ font-size: 14px; }}
  ul {{ padding-left: 18px; font-size: 13px; }}
  @media print {{ body {{ padding: 0; }} .print-btn {{ display: none; }} }}
</style>
</head>
<body>
<div class="container">
  <div class="toolbar">
    <strong style="font-size:12px;color:#71717a">SHADOWHORN UNIFIED TARGET DOSSIER</strong>
    <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
  </div>
  <h1>{target} <span style="font-size:14px;color:#71717a">({ttype})</span></h1>
  <div class="meta">Risk: <strong>{risk_level} ({risk_score}/100)</strong> &middot; Mode: <strong>{'Hybrid (Keyless + ' + esc(', '.join(api_active)) + ')' if api_active else 'Keyless Only'}</strong> &middot; Generated {created}</div>
  <div class="stats">
    <div class="stat"><div class="stat-label">Risk Score</div><div class="stat-val">{risk_score}/100</div></div>
    <div class="stat"><div class="stat-label">Accounts</div><div class="stat-val">{ent.get('accounts_total', 0)}</div></div>
    <div class="stat"><div class="stat-label">Domains / IPs</div><div class="stat-val">{len(ent.get('domains') or [])} / {len(ent.get('ips') or [])}</div></div>
    <div class="stat"><div class="stat-label">Ports / CVEs</div><div class="stat-val">{len(ent.get('open_ports') or [])} / {ent.get('cves_total', 0)}</div></div>
    <div class="stat"><div class="stat-label">Breaches</div><div class="stat-val">{len(ent.get('breaches') or [])}</div></div>
  </div>
  {ai_html}
  <section><h2>Correlated Risk Findings</h2><ul>{factors_html}</ul></section>
  <section><h2>Recommended Actions</h2><ul>{recs_html}</ul></section>
  {f"<section><h2>Discovered Accounts ({len(corr.get('accounts') or [])})</h2><table><thead><tr><th>Platform</th><th>Category</th><th>Name</th><th>URL</th></tr></thead><tbody>{acc_rows}</tbody></table></section>" if acc_rows else ""}
</div>
</body>
</html>"""
