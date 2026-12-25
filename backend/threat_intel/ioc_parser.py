"""
SOC-Grade IOC Refanger and Bulk Extractor.
Accepts raw alert text, firewall logs, phishing headers, or defanged IOCs
(hxxp://evil[.]example[.]com, 1[.]2[.]3[.]4, CVE-2024-12345, MD5/SHA1/SHA256)
and returns clean, deduplicated, typed indicators.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
URL_PATTERN = re.compile(r"\bhttps?://[^\s<>\"'`\])},;]+", re.IGNORECASE)
SHA256_PATTERN = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_PATTERN = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_PATTERN = re.compile(r"\b[a-fA-F0-9]{32}\b")
IPV4_PATTERN = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
DOMAIN_PATTERN = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b"
)

# Common file extensions that look superficially like domain TLDs in logs.
FILE_EXTENSION_TLDS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "mjs", "cjs", "ts",
    "py", "pyc", "rb", "php", "jsp", "asp", "aspx", "sh", "bash", "zsh",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "rtf", "txt", "csv",
    "json", "xml", "yaml", "yml", "ini", "cfg", "conf", "log", "md",
    "zip", "rar", "7z", "tar", "gz", "tgz", "iso", "img", "dmg", "msi", "apk",
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "mp4", "mp3", "wav",
    "html", "htm", "css", "scss", "map", "woff", "woff2", "ttf", "otf",
    "local", "internal", "lan", "home", "corp", "example", "invalid", "localhost",
}


def refang(text: str) -> str:
    """Convert common SOC defanged notations back into standard IOC syntax."""
    if not text:
        return ""
    s = text
    s = re.sub(r"\bhxxps\b", "https", s, flags=re.IGNORECASE)
    s = re.sub(r"\bhxxp\b", "http", s, flags=re.IGNORECASE)
    s = re.sub(r"\bh__ps\b", "https", s, flags=re.IGNORECASE)
    s = re.sub(r"\bh__p\b", "http", s, flags=re.IGNORECASE)
    s = s.replace("[:]", ":")
    s = s.replace("[://]", "://")
    s = s.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    s = re.sub(r"\[dot\]|\(dot\)", ".", s, flags=re.IGNORECASE)
    s = s.replace("[@]", "@").replace("(@)", "@")
    return s


def is_valid_ip(value: str, public_only: bool = False) -> bool:
    """Return True if value is a valid IPv4 or IPv6 address (supports compressed IPv6)."""
    try:
        ip_obj = ipaddress.ip_address(value.strip().strip("[]"))
        if public_only and not ip_obj.is_global:
            return False
        return True
    except ValueError:
        return False


def extract_iocs_from_text(
    text: str, *, include_private_ips: bool = False, max_iocs: int = 100
) -> list[dict[str, str]]:
    """Refang raw text and extract deduplicated IOCs with detected types.

    Returns a list of `{"ioc": str, "ioc_type": str}` ordered by discovery priority:
    CVE -> URL -> Hash (SHA256/SHA1/MD5) -> IP -> Domain.
    """
    normalized = refang(text or "")
    if not normalized.strip():
        return []

    found: list[dict[str, str]] = []
    seen: set[str] = set()
    url_hosts: set[str] = set()

    def add(value: str, ioc_type: str) -> None:
        if len(found) >= max_iocs:
            return
        key = value.lower() if ioc_type != "url" else value
        if key not in seen:
            seen.add(key)
            found.append({"ioc": value, "ioc_type": ioc_type})

    # 1. CVEs
    for m in CVE_PATTERN.findall(normalized):
        add(m.upper(), "cve")

    # 2. URLs
    for raw_url in URL_PATTERN.findall(normalized):
        clean_url = raw_url.rstrip(".,;:!?)")
        parsed = urlparse(clean_url)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            add(clean_url, "url")
            if parsed.hostname:
                url_hosts.add(parsed.hostname.lower())

    # 3. Hashes (extract longest first so substrings aren't double-counted)
    masked = normalized
    for pattern in (SHA256_PATTERN, SHA1_PATTERN, MD5_PATTERN):
        for h in pattern.findall(masked):
            add(h.lower(), "hash")
        masked = pattern.sub(" ", masked)

    # 4. IPv4 addresses
    for ip_str in IPV4_PATTERN.findall(normalized):
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if not include_private_ips and not ip_obj.is_global:
                continue
            add(str(ip_obj), "ip")
        except ValueError:
            continue

    # 4b. IPv6 tokens (including compressed form like 2001:db8::1)
    for token in re.findall(r"[0-9a-fA-F:]{3,39}", normalized):
        if token.count(":") < 2:
            continue
        cand = token.strip(":")
        try:
            ip_obj = ipaddress.ip_address(cand)
            if ip_obj.version != 6:
                continue
            if not include_private_ips and not ip_obj.is_global:
                continue
            add(str(ip_obj), "ip")
        except ValueError:
            continue

    # 5. Domains (exclude file names, already-seen URL hosts, and email local parts)
    email_stripped = re.sub(r"[A-Za-z0-9._%+-]+@", " ", normalized)
    url_stripped = URL_PATTERN.sub(" ", email_stripped)
    for dom in DOMAIN_PATTERN.findall(url_stripped):
        d = dom.lower().rstrip(".")
        tld = d.rsplit(".", 1)[-1]
        if tld in FILE_EXTENSION_TLDS:
            continue
        if d in url_hosts:
            continue
        if is_valid_ip(d):
            continue
        add(d, "domain")

    return found
