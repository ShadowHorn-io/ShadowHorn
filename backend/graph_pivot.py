"""
ShadowHorn Interactive Graph Pivot Engine
Executes live intelligence transforms on any graph node (username, email,
domain, IP, URL, hash, or CVE) and returns deduplicated Cytoscape-ready
nodes and edges to expand an investigation graph interactively.
"""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any
from urllib.parse import urlparse

from domain_recon import normalize_target, recon_target_async
from email_osint import analyze_email_async, validate_email
from threat_intel import detect_ioc_type, lookup_ioc, refang
from username_hunter import hunt_username_async, validate_username


def _node_id(prefix: str, key: str) -> str:
    digest = hashlib.sha1(key.lower().encode("utf-8")).hexdigest()[:10]
    return f"pivot-{prefix}-{digest}"


def _edge_id(src: str, dst: str, rel: str) -> str:
    digest = hashlib.sha1(f"{src}->{dst}:{rel}".encode("utf-8")).hexdigest()[:10]
    return f"pedge-{digest}"


class _GraphBuilder:
    def __init__(self, source_node_id: str):
        self.source_node_id = source_node_id
        self.nodes: list[dict[str, Any]] = []
        self.edges: list[dict[str, Any]] = []
        self._node_ids: set[str] = {source_node_id}
        self._edge_ids: set[str] = set()

    def add_node(self, node_id: str, label: str, node_type: str, **extra: Any) -> str:
        if node_id not in self._node_ids:
            self._node_ids.add(node_id)
            data = {"id": node_id, "label": label[:48], "type": node_type}
            for k, v in extra.items():
                if v is not None and v != "":
                    data[k] = v
            self.nodes.append(data)
        return node_id

    def add_edge(self, source: str, target: str, relationship: str) -> None:
        if source == target:
            return
        eid = _edge_id(source, target, relationship)
        if eid not in self._edge_ids:
            self._edge_ids.add(eid)
            self.edges.append(
                {
                    "id": eid,
                    "source": source,
                    "target": target,
                    "relationship": relationship,
                }
            )


def _clean_domain_from_value(value: str) -> str:
    v = refang(value or "").strip()
    if "://" in v:
        return (urlparse(v).hostname or v).strip().lower()
    if "@" in v:
        return v.rsplit("@", 1)[-1].strip().lower()
    return v


def build_username_pivot_graph(
    source_node_id: str, report: dict[str, Any], max_profiles: int = 25
) -> dict[str, Any]:
    """Convert a Username Hunter report into expandable graph nodes and edges."""
    g = _GraphBuilder(source_node_id)
    found = report.get("found_profiles") or []

    for prof in found[:max_profiles]:
        site = prof.get("site") or "Unknown"
        url = prof.get("url") or ""
        meta = prof.get("metadata") or {}
        nid = _node_id("profile", f"{site}:{url}")
        g.add_node(
            nid,
            site,
            "source",
            platform=site.lower(),
            url=url,
            bio=meta.get("bio"),
            location=meta.get("location"),
            description=f"{prof.get('category', 'OSINT')} ({prof.get('verification', 'meta')})",
            brandColor="#06b6d4",
        )
        g.add_edge(source_node_id, nid, f"profile ({prof.get('category', 'web')})")

    pivots = report.get("pivots") or {}
    for email in (pivots.get("emails") or [])[:10]:
        eid = _node_id("email", email)
        g.add_node(eid, email, "email", fullIoc=email, brandColor="#ec4899")
        g.add_edge(source_node_id, eid, "mined email")

    for loc in (pivots.get("locations") or [])[:5]:
        lid = _node_id("loc", loc)
        g.add_node(lid, loc, "location", location=loc, brandColor="#14b8a6")
        g.add_edge(source_node_id, lid, "located in")

    for site_url in (pivots.get("websites") or [])[:8]:
        host = (urlparse(site_url).hostname or site_url).lower()
        wid = _node_id("domain", host)
        g.add_node(wid, host, "threat_intel", ioc_type="domain", fullIoc=host, url=site_url, brandColor="#8b5cf6")
        g.add_edge(source_node_id, wid, "linked website")

    return {
        "nodes": g.nodes,
        "edges": g.edges,
        "summary": f"Found {report.get('total_found', 0)}/{report.get('total_checked', 0)} profiles (+{len(g.nodes)} nodes)",
    }


def build_email_pivot_graph(source_node_id: str, report: dict[str, Any]) -> dict[str, Any]:
    """Convert an Email OSINT report into expandable graph nodes and edges."""
    g = _GraphBuilder(source_node_id)

    # Organization domain node (skip generic consumer webmail)
    dom_info = report.get("domain_info") or {}
    if dom_info.get("domain") and dom_info.get("domain_type") == "custom_or_corporate":
        dom = dom_info["domain"]
        did = _node_id("domain", dom)
        g.add_node(did, dom, "threat_intel", ioc_type="domain", fullIoc=dom, brandColor="#8b5cf6")
        g.add_edge(source_node_id, did, "email domain")

    # Gravatar & linked accounts
    grav = report.get("gravatar") or {}
    if grav.get("found"):
        gid = _node_id("gravatar", report.get("email", ""))
        g.add_node(
            gid,
            grav.get("display_name") or "Gravatar Profile",
            "source",
            platform="gravatar",
            url=grav.get("profile_url"),
            bio=grav.get("bio"),
            location=grav.get("location"),
            brandColor="#1d4ed8",
        )
        g.add_edge(source_node_id, gid, "gravatar")
        for acc in (grav.get("linked_accounts") or [])[:10]:
            uname = acc.get("username") or acc.get("service")
            if uname:
                aid = _node_id("handle", f"{acc.get('service')}:{uname}")
                g.add_node(aid, f"@{uname}", "username", platform=acc.get("service"), url=acc.get("url"), brandColor="#8b5cf6")
                g.add_edge(gid, aid, f"linked {acc.get('service', 'account')}")

    # GitHub linked accounts
    for acc in ((report.get("github") or {}).get("accounts") or [])[:5]:
        uname = acc.get("username")
        if uname:
            hid = _node_id("gh", uname)
            g.add_node(hid, f"@{uname}", "username", platform="github", url=acc.get("url"), brandColor="#000000")
            g.add_edge(source_node_id, hid, "github account")

    # PGP alternate emails
    for alt in ((report.get("pgp") or {}).get("alternate_emails") or [])[:8]:
        aeid = _node_id("email", alt)
        g.add_node(aeid, alt, "email", fullIoc=alt, brandColor="#ec4899")
        g.add_edge(source_node_id, aeid, "PGP alternate UID")

    # Breaches (XposedOrNot)
    breaches = (report.get("breaches") or {}).get("breaches") or []
    for b in breaches[:12]:
        bname = b.get("name") if isinstance(b, dict) else str(b)
        if bname:
            bid = _node_id("breach", bname)
            g.add_node(
                bid,
                bname,
                "activity",
                description=f"Breach ({b.get('date', 'unknown')})" if isinstance(b, dict) else "Exposed breach",
                brandColor="#f97316",
            )
            g.add_edge(source_node_id, bid, "exposed in breach")

    # HudsonRock stealer flag
    hr = report.get("hudsonrock") or {}
    if hr.get("compromised"):
        sid = _node_id("stealer", report.get("email", ""))
        g.add_node(
            sid,
            f"Info-Stealer ({hr.get('stealers_count', 1)})",
            "threat_intel",
            severity="critical",
            threat_score=90,
            description="Confirmed credential exposure in HudsonRock info-stealer logs",
            brandColor="#ef4444",
        )
        g.add_edge(source_node_id, sid, "stealer compromise")

    return {
        "nodes": g.nodes,
        "edges": g.edges,
        "summary": f"Email risk {report.get('risk_level', 'CLEAN')} ({report.get('risk_score', 0)}/100) (+{len(g.nodes)} nodes)",
    }


def build_domain_pivot_graph(source_node_id: str, report: dict[str, Any]) -> dict[str, Any]:
    """Convert a Domain Recon report into expandable infrastructure graph nodes and edges."""
    g = _GraphBuilder(source_node_id)
    summary = report.get("summary") or {}

    for ip in (summary.get("resolved_ips") or [])[:8]:
        iid = _node_id("ip", ip)
        g.add_node(iid, ip, "threat_intel", ioc_type="ip", fullIoc=ip, brandColor="#3b82f6")
        g.add_edge(source_node_id, iid, "resolves to")

    for port in (summary.get("open_ports") or [])[:15]:
        pid = _node_id("port", f"{report.get('target')}:{port}")
        g.add_node(pid, f"TCP/{port}", "activity", description=f"Open port {port} (Shodan InternetDB)", brandColor="#0ea5e9")
        g.add_edge(source_node_id, pid, "exposes port")

    for cve in (summary.get("cves") or [])[:15]:
        cid = _node_id("cve", cve)
        g.add_node(cid, cve, "threat_intel", ioc_type="cve", fullIoc=cve, severity="high", threat_score=75, brandColor="#ef4444")
        g.add_edge(source_node_id, cid, "vulnerable to")

    for sub in ((report.get("subdomains") or {}).get("subdomains") or [])[:15]:
        sid = _node_id("domain", sub)
        g.add_node(sid, sub, "threat_intel", ioc_type="domain", fullIoc=sub, brandColor="#8b5cf6")
        g.add_edge(source_node_id, sid, "subdomain (crt.sh)")

    registrar = (report.get("rdap") or {}).get("registrar")
    if registrar:
        rid = _node_id("org", registrar)
        g.add_node(rid, registrar, "connection", description="RDAP Registrar", brandColor="#14b8a6")
        g.add_edge(source_node_id, rid, "registered via")

    for asn_item in (report.get("asn") or [])[:3]:
        asn_label = " · ".join(p for p in [asn_item.get("asn"), asn_item.get("org")] if p)
        if asn_label:
            aid = _node_id("asn", asn_label)
            desc = " · ".join(p for p in [asn_item.get("prefix"), asn_item.get("country")] if p)
            g.add_node(aid, asn_label, "connection", description=desc or "ASN / BGP Owner", brandColor="#10b981")
            g.add_edge(source_node_id, aid, "hosted on ASN")

    for lh in (report.get("live_hosts") or [])[:8]:
        host = lh.get("host")
        if host and host != report.get("target"):
            lid = _node_id("domain", host)
            techs = ", ".join((lh.get("technologies") or [])[:4])
            desc = f"HTTP {lh.get('status_code', '')} {lh.get('title') or ''} {f'[{techs}]' if techs else ''}".strip()
            g.add_node(lid, host, "threat_intel", ioc_type="domain", fullIoc=host, url=lh.get("url"), description=desc, brandColor="#8b5cf6")
            g.add_edge(source_node_id, lid, f"live web ({lh.get('status_code', 'HTTP')})")

    return {
        "nodes": g.nodes,
        "edges": g.edges,
        "summary": f"{len(summary.get('resolved_ips') or [])} IPs, {len(summary.get('open_ports') or [])} ports, {len(summary.get('cves') or [])} CVEs, {summary.get('live_hosts_count', 0)} live web, {summary.get('subdomains_count', 0)} subdomains (+{len(g.nodes)} nodes)",
    }


def build_cti_pivot_graph(source_node_id: str, report: dict[str, Any]) -> dict[str, Any]:
    """Convert a CTI lookup result into expandable threat graph nodes and edges."""
    g = _GraphBuilder(source_node_id)
    sources = report.get("sources") or {}
    ts = report.get("threat_score") or {}
    score = ts.get("score", 0)
    sev = ts.get("severity", "unknown")

    kev = sources.get("cisa_kev") or {}
    if kev.get("in_kev"):
        kid = _node_id("kev", report.get("ioc", ""))
        g.add_node(
            kid,
            f"CISA KEV ({kev.get('product') or 'Exploited'})",
            "threat_intel",
            severity="critical",
            threat_score=100,
            description=f"Actively exploited (ransomware: {kev.get('known_ransomware_campaign_use')})",
            brandColor="#ef4444",
        )
        g.add_edge(source_node_id, kid, "actively exploited")

    epss = sources.get("epss") or {}
    if epss.get("found"):
        eid = _node_id("epss", report.get("ioc", ""))
        pct = epss.get("probability_percent", 0)
        g.add_node(
            eid,
            f"EPSS {pct}%",
            "activity",
            description=f"Exploitation probability {pct}% (percentile {epss.get('percentile')}%)",
            brandColor="#f97316" if pct >= 50 else "#3b82f6",
        )
        g.add_edge(source_node_id, eid, "exploit probability")

    idb = sources.get("internetdb") or {}
    if idb.get("found"):
        for port in (idb.get("ports") or [])[:12]:
            pid = _node_id("port", f"{report.get('ioc')}:{port}")
            g.add_node(pid, f"TCP/{port}", "activity", brandColor="#0ea5e9")
            g.add_edge(source_node_id, pid, "open port")
        for cve in (idb.get("vulns") or [])[:12]:
            cid = _node_id("cve", cve)
            g.add_node(cid, cve, "threat_intel", ioc_type="cve", fullIoc=cve, severity="high", threat_score=75, brandColor="#ef4444")
            g.add_edge(source_node_id, cid, "exposes CVE")

    tf = sources.get("threatfox") or {}
    if tf.get("found"):
        malware = (tf.get("results") or [{}])[0].get("malware") or "Malware"
        mid = _node_id("malware", malware)
        g.add_node(mid, malware, "threat_intel", severity="critical", threat_score=90, description="ThreatFox malware family", brandColor="#ef4444")
        g.add_edge(source_node_id, mid, "associated malware")

    mb = sources.get("malwarebazaar") or {}
    if mb.get("found"):
        sig = (mb.get("samples") or [{}])[0].get("signature") or "MalwareBazaar Sample"
        mid = _node_id("malware", sig)
        g.add_node(mid, sig, "threat_intel", severity="critical", threat_score=95, description="MalwareBazaar signature", brandColor="#ef4444")
        g.add_edge(source_node_id, mid, "malware family")

    # Always attach a CTI verdict badge if no deeper sub-artifacts were returned
    if not g.nodes:
        vid = _node_id("verdict", f"{report.get('ioc')}:{score}")
        g.add_node(
            vid,
            f"CTI: {sev.upper()} ({score}/100)",
            "threat_intel",
            severity=sev,
            threat_score=score,
            brandColor="#ef4444" if score >= 60 else ("#eab308" if score >= 20 else "#22c55e"),
        )
        g.add_edge(source_node_id, vid, "cti verdict")

    return {
        "nodes": g.nodes,
        "edges": g.edges,
        "summary": f"CTI Score {score}/100 ({sev.upper()}) (+{len(g.nodes)} nodes)",
    }


def run_pivot_transform(
    transform: str,
    value: str,
    source_node_id: str,
    api_keys: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute one named graph pivot transform and return expandable Cytoscape elements."""
    tf = (transform or "").strip().lower()
    raw_val = (value or "").strip()
    keys = api_keys or {}

    if not raw_val:
        raise ValueError("Pivot value is required")
    if not source_node_id:
        raise ValueError("source_node_id is required")

    if tf == "username_hunt":
        clean_user = validate_username(raw_val)
        report = asyncio.run(hunt_username_async(clean_user))
        graph = build_username_pivot_graph(source_node_id, report)
        return {"transform": tf, "value": clean_user, **graph, "raw": report}

    if tf == "email_intel":
        clean_email = validate_email(raw_val)
        report = asyncio.run(analyze_email_async(clean_email, github_token=keys.get("github", "")))
        graph = build_email_pivot_graph(source_node_id, report)
        return {"transform": tf, "value": clean_email, **graph, "raw": report}

    if tf == "domain_recon":
        dom_val = _clean_domain_from_value(raw_val)
        clean_target, _ = normalize_target(dom_val)
        report = asyncio.run(recon_target_async(clean_target))
        graph = build_domain_pivot_graph(source_node_id, report)
        return {"transform": tf, "value": clean_target, **graph, "raw": report}

    if tf == "cti_lookup":
        refanged = refang(raw_val).strip()
        if detect_ioc_type(refanged) == "unknown":
            raise ValueError(f"{raw_val!r} is not a recognized IP, domain, URL, hash, or CVE")
        report = lookup_ioc(refanged, keys)
        graph = build_cti_pivot_graph(source_node_id, report)
        return {"transform": tf, "value": report["ioc"], **graph, "raw": report}

    raise ValueError(
        f"Unknown transform {transform!r} (valid: username_hunt, email_intel, domain_recon, cti_lookup)"
    )
