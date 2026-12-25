"""
Keyless High-Signal Threat Intelligence Collectors:
  1. CISA KEV (Known Exploited Vulnerabilities) — cached catalog lookup
  2. FIRST EPSS (Exploit Prediction Scoring System) — real-world exploit probability
  3. Shodan InternetDB — free, unlimited open ports, CPEs, CVEs, and tags for IPv4
"""

from __future__ import annotations

import threading
import time
from typing import Any
from urllib.parse import quote

import requests

USER_AGENT = "ShadowHorn-CTI/1.2 (+https://github.com/ShadowHorn-io/ShadowHorn)"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
INTERNETDB_URL = "https://internetdb.shodan.io"

_KEV_CACHE_TTL = 6 * 3600  # 6 hours
_kev_lock = threading.Lock()
_kev_index: dict[str, dict[str, Any]] = {}
_kev_loaded_at: float = 0.0


def _load_cisa_kev_catalog() -> dict[str, dict[str, Any]]:
    """Fetch and cache the official CISA KEV catalog indexed by CVE ID."""
    global _kev_index, _kev_loaded_at
    now = time.time()
    with _kev_lock:
        if _kev_index and (now - _kev_loaded_at) < _KEV_CACHE_TTL:
            return _kev_index

    resp = requests.get(
        CISA_KEV_URL,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        timeout=15,
    )
    resp.raise_for_status()
    payload = resp.json()
    idx: dict[str, dict[str, Any]] = {}
    for item in payload.get("vulnerabilities") or []:
        cve = (item.get("cveID") or "").strip().upper()
        if cve:
            idx[cve] = item

    with _kev_lock:
        _kev_index = idx
        _kev_loaded_at = time.time()
    return idx


def lookup_cisa_kev(cve_id: str) -> dict[str, Any]:
    """Check whether cve_id is in CISA's Known Exploited Vulnerabilities catalog."""
    cve = (cve_id or "").strip().upper()
    if not cve:
        return {"found": False, "in_kev": False}
    try:
        catalog = _load_cisa_kev_catalog()
        entry = catalog.get(cve)
        if not entry:
            return {"found": False, "in_kev": False, "cve_id": cve}
        return {
            "found": True,
            "in_kev": True,
            "cve_id": cve,
            "vendor": entry.get("vendorProject"),
            "product": entry.get("product"),
            "vulnerability_name": entry.get("vulnerabilityName"),
            "date_added": entry.get("dateAdded"),
            "due_date": entry.get("dueDate"),
            "known_ransomware_campaign_use": entry.get("knownRansomwareCampaignUse"),
            "required_action": entry.get("requiredAction"),
            "short_description": entry.get("shortDescription"),
        }
    except Exception as exc:
        return {"found": False, "in_kev": False, "error": f"CISA KEV unavailable: {exc}"}


def lookup_epss(cve_id: str) -> dict[str, Any]:
    """Query FIRST.org EPSS for real-world exploitation probability (0-100%)."""
    cve = (cve_id or "").strip().upper()
    if not cve:
        return {"found": False}
    try:
        resp = requests.get(
            EPSS_URL,
            params={"cve": cve},
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            timeout=10,
        )
        if resp.status_code != 200:
            return {"found": False, "error": f"EPSS HTTP {resp.status_code}"}
        items = resp.json().get("data") or []
        if not items:
            return {"found": False, "cve_id": cve}
        entry = items[0]
        epss_val = float(entry.get("epss", 0.0))
        pct_val = float(entry.get("percentile", 0.0))
        return {
            "found": True,
            "cve_id": cve,
            "epss": round(epss_val, 5),
            "probability_percent": round(epss_val * 100.0, 2),
            "percentile": round(pct_val * 100.0, 2),
            "date": entry.get("date"),
        }
    except Exception as exc:
        return {"found": False, "error": f"EPSS lookup failed: {exc}"}


def lookup_internetdb(ip: str) -> dict[str, Any]:
    """Query Shodan InternetDB (100% free, keyless) for open ports, CPEs, and CVEs."""
    ip = (ip or "").strip()
    if not ip or ":" in ip:
        return {"found": False, "ip": ip}
    try:
        resp = requests.get(
            f"{INTERNETDB_URL}/{quote(ip)}",
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            timeout=10,
        )
        if resp.status_code == 404:
            return {"found": False, "ip": ip, "ports": [], "vulns": [], "cpes": [], "hostnames": [], "tags": []}
        if resp.status_code != 200:
            return {"found": False, "ip": ip, "error": f"InternetDB HTTP {resp.status_code}"}
        data = resp.json()
        ports = sorted(data.get("ports") or [])
        vulns = sorted(data.get("vulns") or [])
        return {
            "found": True,
            "ip": ip,
            "ports": ports,
            "open_port_count": len(ports),
            "vulns": vulns,
            "vuln_count": len(vulns),
            "cpes": data.get("cpes") or [],
            "hostnames": data.get("hostnames") or [],
            "tags": data.get("tags") or [],
        }
    except Exception as exc:
        return {"found": False, "ip": ip, "error": f"InternetDB lookup failed: {exc}"}
