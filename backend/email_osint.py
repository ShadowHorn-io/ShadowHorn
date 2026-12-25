"""
ShadowHorn Keyless Email Intelligence Engine
Runs 7 parallel, zero-API-key intelligence probes for an email address:
  1. Provider & disposable-domain classification
  2. DNS MX / SPF / DMARC security audit (via DNS-over-HTTPS)
  3. Gravatar profile, avatar, and linked verified accounts
  4. OpenPGP / Ubuntu HKP keyserver lookup (fingerprints & alternate UIDs)
  5. XposedOrNot free breach lookup & exposed data classes
  6. GitHub email-to-account pivot
  7. HudsonRock Cavalier info-stealer compromise check
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import time
from typing import Any
from urllib.parse import quote, quote_plus, unquote

import aiohttp

logger = logging.getLogger(__name__)

EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
UID_EMAIL_RE = re.compile(r"<([^<>@\s]+@[^<>@\s]+\.[^<>@\s]+)>")
DMARC_POLICY_RE = re.compile(r"\bp=(none|quarantine|reject)\b", re.IGNORECASE)

USER_AGENT = "ShadowHorn-OSINT/1.2 (+https://github.com/ShadowHorn-io/ShadowHorn)"

CONSUMER_PROVIDERS = {
    "gmail.com": "Google Gmail",
    "googlemail.com": "Google Gmail",
    "outlook.com": "Microsoft Outlook",
    "hotmail.com": "Microsoft Outlook",
    "live.com": "Microsoft Outlook",
    "msn.com": "Microsoft Outlook",
    "proton.me": "Proton Mail",
    "protonmail.com": "Proton Mail",
    "pm.me": "Proton Mail",
    "icloud.com": "Apple iCloud",
    "me.com": "Apple iCloud",
    "yahoo.com": "Yahoo Mail",
    "ymail.com": "Yahoo Mail",
    "fastmail.com": "Fastmail",
    "tutanota.com": "Tuta",
    "tuta.io": "Tuta",
    "zoho.com": "Zoho Mail",
    "gmx.com": "GMX",
    "yandex.ru": "Yandex Mail",
    "yandex.com": "Yandex Mail",
}

DISPOSABLE_DOMAINS = {
    "mailinator.com",
    "guerrillamail.com",
    "guerrillamailblock.com",
    "10minutemail.com",
    "tempmail.com",
    "temp-mail.org",
    "yopmail.com",
    "throwaway.email",
    "trashmail.com",
    "sharklasers.com",
    "getnada.com",
    "dispostable.com",
    "maildrop.cc",
    "mintemail.com",
    "mohmal.com",
    "fakeinbox.com",
    "burnermail.io",
    "cock.li",
}


def validate_email(email: str) -> str:
    clean = (email or "").strip().lower()
    if not clean or len(clean) > 254 or not EMAIL_RE.match(clean):
        raise ValueError("Invalid email address format")
    return clean


def classify_domain(domain: str) -> dict[str, Any]:
    d = domain.lower().strip()
    is_disposable = d in DISPOSABLE_DOMAINS
    provider = CONSUMER_PROVIDERS.get(d)
    if is_disposable:
        domain_type = "disposable"
    elif provider:
        domain_type = "consumer"
    else:
        domain_type = "custom_or_corporate"
    return {
        "domain": d,
        "provider": provider or "Custom / Organization",
        "domain_type": domain_type,
        "is_disposable": is_disposable,
    }


def detect_mx_provider(mx_records: list[str]) -> str:
    joined = " ".join(mx_records).lower()
    if not joined:
        return "None"
    if "google.com" in joined or "googlemail.com" in joined:
        return "Google Workspace / Gmail"
    if "protection.outlook.com" in joined or "olc.protection.outlook.com" in joined:
        return "Microsoft 365 / Exchange Online"
    if "protonmail.ch" in joined:
        return "Proton Mail"
    if "fastmail" in joined or "messagingengine.com" in joined:
        return "Fastmail"
    if "mimecast" in joined:
        return "Mimecast"
    if "pphosted.com" in joined or "proofpoint" in joined:
        return "Proofpoint"
    if "zoho" in joined:
        return "Zoho Mail"
    if "amazonses.com" in joined:
        return "Amazon SES"
    if "icloud.com" in joined:
        return "Apple iCloud"
    if "yahoodns.net" in joined:
        return "Yahoo Mail"
    if "cloudflare.net" in joined:
        return "Cloudflare Email Routing"
    return "Custom / Self-Hosted"


def parse_hkp_index(text: str) -> list[dict[str, Any]]:
    """Parse RFC-draft HKP machine-readable index output (`pub:` / `uid:` lines)."""
    keys: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in (text or "").splitlines():
        parts = line.split(":")
        if not parts:
            continue
        tag = parts[0]
        if tag == "pub" and len(parts) >= 5:
            current = {
                "fingerprint": parts[1],
                "algo": parts[2],
                "bits": parts[3],
                "created_timestamp": parts[4],
                "uids": [],
                "emails": [],
            }
            keys.append(current)
        elif tag == "uid" and current is not None and len(parts) >= 2:
            uid_str = unquote(parts[1]).strip()
            if uid_str and uid_str not in current["uids"]:
                current["uids"].append(uid_str)
            for em in UID_EMAIL_RE.findall(uid_str):
                em_low = em.lower()
                if em_low not in current["emails"]:
                    current["emails"].append(em_low)
    return keys


async def _doh_query(session: aiohttp.ClientSession, name: str, rrtype: str) -> list[str]:
    url = f"https://cloudflare-dns.com/dns-query?name={quote(name)}&type={quote(rrtype)}"
    headers = {"Accept": "application/dns-json", "User-Agent": USER_AGENT}
    try:
        async with session.get(url, headers=headers) as resp:
            if resp.status != 200:
                return []
            data = await resp.json(content_type=None)
            answers = data.get("Answer") or []
            return [str(a.get("data", "")).strip('"') for a in answers if a.get("data")]
    except Exception:
        return []


async def probe_dns_security(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    mx_raw, txt_raw, dmarc_raw = await asyncio.gather(
        _doh_query(session, domain, "MX"),
        _doh_query(session, domain, "TXT"),
        _doh_query(session, f"_dmarc.{domain}", "TXT"),
    )
    spf = next((t for t in txt_raw if t.lower().startswith("v=spf1")), None)
    dmarc = next((t for t in dmarc_raw if t.lower().startswith("v=dmarc1")), None)
    dmarc_policy = None
    if dmarc:
        m = DMARC_POLICY_RE.search(dmarc)
        if m:
            dmarc_policy = m.group(1).lower()
    return {
        "mx_records": mx_raw[:10],
        "has_mx": len(mx_raw) > 0,
        "mail_provider": detect_mx_provider(mx_raw),
        "spf": spf,
        "has_spf": spf is not None,
        "dmarc": dmarc,
        "dmarc_policy": dmarc_policy,
    }


async def probe_gravatar(session: aiohttp.ClientSession, email: str) -> dict[str, Any]:
    md5_hash = hashlib.md5(email.encode("utf-8")).hexdigest()
    sha256_hash = hashlib.sha256(email.encode("utf-8")).hexdigest()
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}

    result: dict[str, Any] = {
        "found": False,
        "md5": md5_hash,
        "sha256": sha256_hash,
        "avatar_url": None,
        "profile_url": None,
        "display_name": None,
        "bio": None,
        "location": None,
        "linked_accounts": [],
        "urls": [],
    }

    # Check Gravatar JSON profile first (rich metadata + verified linked accounts)
    try:
        async with session.get(f"https://en.gravatar.com/{sha256_hash}.json", headers=headers) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                entries = data.get("entry") or []
                if entries:
                    entry = entries[0]
                    result["found"] = True
                    result["profile_url"] = entry.get("profileUrl") or f"https://gravatar.com/{md5_hash}"
                    result["avatar_url"] = entry.get("thumbnailUrl") or f"https://www.gravatar.com/avatar/{md5_hash}?s=200"
                    result["display_name"] = entry.get("displayName") or entry.get("preferredUsername")
                    result["bio"] = entry.get("aboutMe")
                    result["location"] = entry.get("currentLocation")
                    for acc in entry.get("accounts") or []:
                        result["linked_accounts"].append({
                            "service": acc.get("shortname") or acc.get("domain"),
                            "username": acc.get("username"),
                            "url": acc.get("url"),
                        })
                    for u in entry.get("urls") or []:
                        if u.get("value"):
                            result["urls"].append(u["value"])
                    return result
    except Exception:
        pass

    # Fallback: check whether a custom avatar exists (even when full profile is private)
    try:
        avatar_url = f"https://www.gravatar.com/avatar/{md5_hash}?d=404&s=200"
        async with session.head(avatar_url, headers={"User-Agent": USER_AGENT}) as resp:
            if resp.status == 200:
                result["found"] = True
                result["avatar_url"] = avatar_url
                result["profile_url"] = f"https://gravatar.com/{md5_hash}"
    except Exception:
        pass

    return result


async def probe_pgp_keyservers(session: aiohttp.ClientSession, email: str) -> dict[str, Any]:
    headers = {"User-Agent": USER_AGENT}
    keys: list[dict[str, Any]] = []
    seen_fps: set[str] = set()

    # 1. Ubuntu HKP keyserver (machine-readable index with UIDs + alternate emails)
    hkp_url = f"https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search={quote_plus(email)}"
    try:
        async with session.get(hkp_url, headers=headers) as resp:
            if resp.status == 200:
                text = await resp.text()
                for k in parse_hkp_index(text):
                    fp = k.get("fingerprint")
                    if fp and fp not in seen_fps:
                        seen_fps.add(fp)
                        k["source"] = "keyserver.ubuntu.com"
                        keys.append(k)
    except Exception:
        pass

    # 2. keys.openpgp.org verified key check
    openpgp_url = f"https://keys.openpgp.org/vks/v1/by-email/{quote(email)}"
    openpgp_found = False
    try:
        async with session.head(openpgp_url, headers=headers) as resp:
            if resp.status == 200:
                openpgp_found = True
    except Exception:
        pass

    alternate_emails = sorted({
        em for k in keys for em in k.get("emails", []) if em != email
    })
    uids = []
    for k in keys:
        for uid in k.get("uids", []):
            if uid not in uids:
                uids.append(uid)

    return {
        "found": len(keys) > 0 or openpgp_found,
        "openpgp_verified": openpgp_found,
        "keys": keys[:10],
        "uids": uids[:15],
        "alternate_emails": alternate_emails[:15],
    }


async def probe_xposedornot(session: aiohttp.ClientSession, email: str) -> dict[str, Any]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    url = f"https://api.xposedornot.com/v1/breach-analytics?email={quote_plus(email)}"
    try:
        async with session.get(url, headers=headers) as resp:
            if resp.status == 404:
                return {"found": False, "breach_count": 0, "breaches": [], "exposed_data": []}
            if resp.status != 200:
                return {"found": False, "breach_count": 0, "breaches": [], "exposed_data": [], "error": f"HTTP {resp.status}"}
            data = await resp.json(content_type=None)
            exposed = (data.get("ExposedBreaches") or {}).get("breaches_details") or []
            if not exposed:
                # Some responses return breach names under BreachesSummary
                summary_str = (data.get("BreachesSummary") or {}).get("site") or ""
                names = [s.strip() for s in summary_str.split(";") if s.strip()]
                return {
                    "found": len(names) > 0,
                    "breach_count": len(names),
                    "breaches": [{"name": n} for n in names],
                    "exposed_data": [],
                }

            breaches = []
            data_classes: set[str] = set()
            for b in exposed:
                xposed_data = [x.strip() for x in str(b.get("xposed_data") or "").split(";") if x.strip()]
                data_classes.update(xposed_data)
                breaches.append({
                    "name": b.get("breach"),
                    "domain": b.get("domain"),
                    "date": b.get("xposed_date"),
                    "records": b.get("xposed_records"),
                    "industry": b.get("industry"),
                    "password_risk": b.get("password_risk"),
                    "exposed_data": xposed_data,
                })
            return {
                "found": len(breaches) > 0,
                "breach_count": len(breaches),
                "breaches": breaches[:30],
                "exposed_data": sorted(data_classes),
                "risk": (data.get("BreachMetrics") or {}).get("risk"),
            }
    except Exception as exc:
        return {"found": False, "breach_count": 0, "breaches": [], "exposed_data": [], "error": type(exc).__name__}


async def probe_github_email(
    session: aiohttp.ClientSession, email: str, github_token: str = ""
) -> dict[str, Any]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    if github_token:
        headers["Authorization"] = f"token {github_token}"
    url = f"https://api.github.com/search/users?q={quote_plus(email)}+in:email&per_page=5"
    try:
        async with session.get(url, headers=headers) as resp:
            if resp.status != 200:
                return {"found": False, "accounts": []}
            data = await resp.json(content_type=None)
            items = data.get("items") or []
            accounts = [
                {
                    "username": it.get("login"),
                    "url": it.get("html_url"),
                    "avatar_url": it.get("avatar_url"),
                }
                for it in items
            ]
            return {"found": len(accounts) > 0, "accounts": accounts}
    except Exception:
        return {"found": False, "accounts": []}


async def probe_hudsonrock_email(session: aiohttp.ClientSession, email: str) -> dict[str, Any]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={quote_plus(email)}"
    try:
        async with session.get(url, headers=headers) as resp:
            if resp.status != 200:
                return {"compromised": False, "stealers_count": 0, "stealers": []}
            data = await resp.json(content_type=None)
            stealers = data.get("stealers") or []
            return {
                "compromised": len(stealers) > 0,
                "stealers_count": len(stealers),
                "total_user_services": data.get("total_user_services", 0),
                "total_corporate_services": data.get("total_corporate_services", 0),
                "stealers": stealers[:10],
            }
    except Exception:
        return {"compromised": False, "stealers_count": 0, "stealers": []}


def compute_email_risk(
    domain_info: dict[str, Any],
    dns_info: dict[str, Any],
    breach_info: dict[str, Any],
    stealer_info: dict[str, Any],
) -> tuple[int, str]:
    """Compute a 0-100 risk score and severity label for the email."""
    score = 0
    if stealer_info.get("compromised"):
        score += 55
    breach_count = int(breach_info.get("breach_count") or 0)
    if breach_count > 0:
        score += min(35, 12 + breach_count * 5)
    if domain_info.get("is_disposable"):
        score += 20
    if not dns_info.get("has_mx"):
        score += 10
    if dns_info.get("dmarc_policy") in (None, "none"):
        score += 5

    score = min(100, score)
    if score >= 70:
        level = "CRITICAL"
    elif score >= 45:
        level = "HIGH"
    elif score >= 20:
        level = "MEDIUM"
    elif score > 0:
        level = "LOW"
    else:
        level = "CLEAN"
    return score, level


async def analyze_email_async(
    email: str, github_token: str = "", timeout: float = 12.0
) -> dict[str, Any]:
    """Run all keyless email intelligence probes concurrently."""
    clean_email = validate_email(email)
    local_part, domain = clean_email.split("@", 1)
    domain_info = classify_domain(domain)

    started = time.perf_counter()
    client_timeout = aiohttp.ClientTimeout(total=timeout, connect=5.0)
    async with aiohttp.ClientSession(timeout=client_timeout) as session:
        dns_info, gravatar, pgp, breaches, gh, hudson = await asyncio.gather(
            probe_dns_security(session, domain),
            probe_gravatar(session, clean_email),
            probe_pgp_keyservers(session, clean_email),
            probe_xposedornot(session, clean_email),
            probe_github_email(session, clean_email, github_token=github_token),
            probe_hudsonrock_email(session, clean_email),
        )

    risk_score, risk_level = compute_email_risk(domain_info, dns_info, breaches, hudson)

    # Aggregate high-value pivot artifacts discovered across all sources
    linked_handles: set[str] = set()
    linked_names: list[str] = []
    linked_urls: list[str] = []

    if gravatar.get("display_name"):
        linked_names.append(gravatar["display_name"])
    for acc in gravatar.get("linked_accounts") or []:
        if acc.get("username"):
            linked_handles.add(str(acc["username"]).lower())
        if acc.get("url"):
            linked_urls.append(acc["url"])
    for u in gravatar.get("urls") or []:
        if u not in linked_urls:
            linked_urls.append(u)

    for acc in gh.get("accounts") or []:
        if acc.get("username"):
            linked_handles.add(str(acc["username"]).lower())
        if acc.get("url") and acc["url"] not in linked_urls:
            linked_urls.append(acc["url"])

    for uid in pgp.get("uids") or []:
        name_part = uid.split("<", 1)[0].strip()
        if name_part and name_part not in linked_names:
            linked_names.append(name_part)

    return {
        "email": clean_email,
        "local_part": local_part,
        "domain_info": domain_info,
        "dns_security": dns_info,
        "gravatar": gravatar,
        "pgp": pgp,
        "breaches": breaches,
        "github": gh,
        "hudsonrock": hudson,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "elapsed_seconds": round(time.perf_counter() - started, 2),
        "pivots": {
            "handles": sorted(linked_handles),
            "names": linked_names[:10],
            "alternate_emails": pgp.get("alternate_emails") or [],
            "urls": linked_urls[:15],
        },
    }


def analyze_email(email: str, github_token: str = "") -> dict[str, Any]:
    """Synchronous wrapper for Flask routes and CLI scripts."""
    return asyncio.run(analyze_email_async(email=email, github_token=github_token))
