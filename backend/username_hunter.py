"""
ShadowHorn Async Username Hunter
High-concurrency multi-platform username discovery with JSON API verification,
false-positive filtering, OpenGraph/profile metadata extraction, and pivot mining.
"""

from __future__ import annotations

import asyncio
import html as html_lib
import json
import logging
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import aiohttp

logger = logging.getLogger(__name__)

SITES_FILE = Path(__file__).resolve().parent / "data" / "username_sites.json"
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
HANDLE_RE = re.compile(r"(?<![A-Za-z0-9._%+-])@([A-Za-z0-9_]{3,30})\b")
TAG_RE = re.compile(r"<[^>]+>")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
META_TAG_RE = re.compile(r"<meta\s+([^>]+)>", re.IGNORECASE)
ATTR_RE = re.compile(r'([a-zA-Z0-9:_-]+)\s*=\s*["\']([^"\']*)["\']')

MAX_BODY_BYTES = 128 * 1024
DEFAULT_CONCURRENCY = 35
DEFAULT_TIMEOUT = 8.0

# Generic soft-404 login/error redirect paths that indicate a missing account.
SOFT_404_REDIRECT_MARKERS = ("/login", "/signin", "/sign_in", "/404", "/not-found", "/error")

# Domains to ignore when extracting external pivot websites from bios/HTML.
NOISE_DOMAINS = {
    "w3.org",
    "schema.org",
    "ogp.me",
    "gravatar.com",
    "githubusercontent.com",
    "cloudflare.com",
    "googleapis.com",
    "gstatic.com",
    "creativecommons.org",
}

_CACHED_SITES: list[dict[str, Any]] | None = None


def load_sites(sites_path: Path | None = None) -> list[dict[str, Any]]:
    """Load the curated platform catalog from JSON."""
    global _CACHED_SITES
    if sites_path is None and _CACHED_SITES is not None:
        return _CACHED_SITES
    path = sites_path or SITES_FILE
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if sites_path is None:
        _CACHED_SITES = data
    return data


def get_catalog_summary(sites_path: Path | None = None) -> dict[str, Any]:
    """Return catalog count and per-category breakdown for UI display."""
    sites = load_sites(sites_path)
    counts = Counter(s.get("category", "Other") for s in sites)
    api_backed = sum(1 for s in sites if s.get("mode") == "json_api")
    return {
        "total_sites": len(sites),
        "api_backed_sites": api_backed,
        "categories": dict(sorted(counts.items())),
    }


def validate_username(username: str) -> str:
    """Validate and clean a username to prevent path/URL injection."""
    clean = (username or "").strip().lstrip("@")
    if not clean or not USERNAME_RE.match(clean):
        raise ValueError(
            "Invalid username format (use 1-63 alphanumeric characters, '.', '_', or '-')"
        )
    return clean


def _get_nested(obj: Any, dotted_path: str) -> Any:
    """Resolve a dotted field path like 'profile.bio' safely."""
    cur = obj
    for part in dotted_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _strip_html(raw: str) -> str:
    if not raw:
        return ""
    cleaned = TAG_RE.sub(" ", str(raw))
    cleaned = html_lib.unescape(cleaned)
    return " ".join(cleaned.split()).strip()


def extract_html_metadata(body: str) -> dict[str, str]:
    """Extract OpenGraph / meta / title fields from an HTML response."""
    meta: dict[str, str] = {}
    og: dict[str, str] = {}

    for match in META_TAG_RE.finditer(body):
        attrs = {k.lower(): v for k, v in ATTR_RE.findall(match.group(1))}
        key = (attrs.get("property") or attrs.get("name") or "").lower()
        val = attrs.get("content", "").strip()
        if key and val:
            og[key] = html_lib.unescape(val)

    title_val = og.get("og:title") or og.get("twitter:title")
    if not title_val:
        tm = TITLE_RE.search(body)
        if tm:
            title_val = _strip_html(tm.group(1))
    if title_val:
        meta["display_name"] = title_val[:140]

    desc = og.get("og:description") or og.get("description") or og.get("twitter:description")
    if desc:
        meta["bio"] = _strip_html(desc)[:320]

    image = og.get("og:image") or og.get("twitter:image")
    if image and image.startswith(("http://", "https://")):
        meta["avatar_url"] = image[:400]

    return meta


def extract_pivots_from_text(text: str) -> dict[str, list[str]]:
    """Mine emails, external websites, and @handles from profile text."""
    if not text:
        return {"emails": [], "websites": [], "handles": []}

    emails = sorted({e.lower() for e in EMAIL_RE.findall(text) if not e.lower().endswith(".png")})
    handles = sorted({h.lower() for h in HANDLE_RE.findall(text)})
    websites = []
    seen_urls = set()
    for raw_url in URL_RE.findall(text):
        u = raw_url.rstrip(".,);:\"'<>")
        host = (urlparse(u).hostname or "").lower()
        if not host or any(host == nd or host.endswith("." + nd) for nd in NOISE_DOMAINS):
            continue
        if u not in seen_urls:
            seen_urls.add(u)
            websites.append(u)
    return {"emails": emails, "websites": websites[:10], "handles": handles[:10]}


def _evaluate_json_response(
    site: dict[str, Any], payload: Any
) -> tuple[bool, dict[str, Any]]:
    """Evaluate a JSON API payload against site detection rules and extract metadata."""
    target = payload
    if site.get("json_root"):
        target = _get_nested(target, site["json_root"])

    if site.get("json_list_first"):
        if not isinstance(target, list) or len(target) == 0:
            return False, {}
        target = target[0]

    if not isinstance(target, dict):
        return False, {}

    if site.get("json_bool_true"):
        val = _get_nested(target, site["json_bool_true"])
        if val is not True:
            return False, {}
        return True, {}

    exists_key = site.get("json_exists")
    if exists_key:
        val = _get_nested(target, exists_key)
        if val is None or val == "" or val is False:
            return False, {}

    meta: dict[str, Any] = {}
    for out_key, src_path in (site.get("fields") or {}).items():
        val = _get_nested(target, src_path)
        if val is None or val == "":
            continue
        if isinstance(val, str):
            val = _strip_html(val)[:320]
            if not val:
                continue
        meta[out_key] = val

    return True, meta


def _evaluate_html_response(
    site: dict[str, Any],
    username: str,
    status: int,
    final_url: str,
    body: str,
) -> tuple[bool, str, dict[str, Any]]:
    """Evaluate an HTML profile page with multi-layer false-positive rejection."""
    if status != 200:
        return False, "none", {}

    # Reject soft-404 redirects to login/error pages unless probe URL itself is login-like.
    parsed_final = urlparse(final_url)
    path_lower = (parsed_final.path or "").lower()
    if any(marker in path_lower for marker in SOFT_404_REDIRECT_MARKERS):
        return False, "none", {}

    body_lower = body.lower()

    for marker in site.get("not_found") or []:
        if marker.lower() in body_lower:
            return False, "none", {}

    require_text = site.get("require_text")
    if require_text and require_text.lower() not in body_lower:
        return False, "none", {}

    meta = extract_html_metadata(body)

    # Confidence grading: high if username appears in title/metadata/body or require_text matched.
    u_lower = username.lower()
    title_or_bio = f"{meta.get('display_name', '')} {meta.get('bio', '')}".lower()
    if require_text or u_lower in title_or_bio:
        confidence = "high"
    elif u_lower in body_lower:
        confidence = "medium"
    else:
        # Page returned 200 without mentioning the username anywhere — likely soft 404.
        return False, "none", {}

    return True, confidence, meta


async def _check_single_site(
    session: aiohttp.ClientSession,
    semaphore: asyncio.Semaphore,
    site: dict[str, Any],
    username: str,
) -> dict[str, Any]:
    """Probe one platform and return a structured result dict."""
    encoded = quote(username, safe="-_.")
    profile_url = site["url"].replace("{u}", encoded)
    probe_url = (site.get("probe_url") or site["url"]).replace("{u}", encoded)
    mode = site.get("mode", "html")

    headers = {
        "User-Agent": "ShadowHorn-OSINT/1.2 (+https://github.com/ShadowHorn-io/ShadowHorn)",
        "Accept": "application/json" if mode == "json_api" else "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }

    started = time.perf_counter()
    async with semaphore:
        try:
            async with session.get(probe_url, headers=headers, allow_redirects=True) as resp:
                raw_bytes = await resp.content.read(MAX_BODY_BYTES)
                elapsed_ms = int((time.perf_counter() - started) * 1000)
                status = resp.status
                final_url = str(resp.url)

                if mode == "json_api":
                    if status != 200:
                        return {
                            "site": site["name"],
                            "category": site.get("category", "Other"),
                            "url": profile_url,
                            "found": False,
                            "status_code": status,
                            "latency_ms": elapsed_ms,
                        }
                    try:
                        payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
                    except json.JSONDecodeError:
                        return {
                            "site": site["name"],
                            "category": site.get("category", "Other"),
                            "url": profile_url,
                            "found": False,
                            "status_code": status,
                            "latency_ms": elapsed_ms,
                        }
                    found, meta = _evaluate_json_response(site, payload)
                    if not found:
                        return {
                            "site": site["name"],
                            "category": site.get("category", "Other"),
                            "url": profile_url,
                            "found": False,
                            "status_code": status,
                            "latency_ms": elapsed_ms,
                        }
                    pivots = extract_pivots_from_text(
                        f"{meta.get('bio', '')} {meta.get('website', '')}"
                    )
                    return {
                        "site": site["name"],
                        "category": site.get("category", "Other"),
                        "url": profile_url,
                        "found": True,
                        "confidence": "high",
                        "verification": "json_api",
                        "status_code": status,
                        "latency_ms": elapsed_ms,
                        "metadata": meta,
                        "pivots": pivots,
                    }

                # HTML / status mode
                body = raw_bytes.decode("utf-8", errors="replace")
                found, confidence, meta = _evaluate_html_response(
                    site, username, status, final_url, body
                )
                if not found:
                    return {
                        "site": site["name"],
                        "category": site.get("category", "Other"),
                        "url": profile_url,
                        "found": False,
                        "status_code": status,
                        "latency_ms": elapsed_ms,
                    }

                pivots = extract_pivots_from_text(
                    f"{meta.get('display_name', '')} {meta.get('bio', '')}"
                )
                return {
                    "site": site["name"],
                    "category": site.get("category", "Other"),
                    "url": profile_url,
                    "found": True,
                    "confidence": confidence,
                    "verification": "html_meta",
                    "status_code": status,
                    "latency_ms": elapsed_ms,
                    "metadata": meta,
                    "pivots": pivots,
                }
        except (asyncio.TimeoutError, aiohttp.ClientError) as exc:
            return {
                "site": site["name"],
                "category": site.get("category", "Other"),
                "url": profile_url,
                "found": False,
                "error": type(exc).__name__,
                "latency_ms": int((time.perf_counter() - started) * 1000),
            }
        except Exception as exc:
            logger.debug("Username probe error for %s: %s", site["name"], exc)
            return {
                "site": site["name"],
                "category": site.get("category", "Other"),
                "url": profile_url,
                "found": False,
                "error": str(exc)[:120],
                "latency_ms": int((time.perf_counter() - started) * 1000),
            }


async def hunt_username_async(
    username: str,
    categories: list[str] | None = None,
    concurrency: int = DEFAULT_CONCURRENCY,
    timeout: float = DEFAULT_TIMEOUT,
    sites: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Scan all curated platforms concurrently and aggregate discovered profiles & pivots."""
    clean_user = validate_username(username)
    catalog = sites if sites is not None else load_sites()

    if categories:
        cat_set = {c.strip().lower() for c in categories if c.strip()}
        catalog = [s for s in catalog if s.get("category", "").lower() in cat_set]

    started = time.perf_counter()
    semaphore = asyncio.Semaphore(max(1, min(concurrency, 60)))
    connector = aiohttp.TCPConnector(limit=max(10, concurrency), ttl_dns_cache=300)
    client_timeout = aiohttp.ClientTimeout(total=timeout, connect=4.0, sock_read=timeout)

    async with aiohttp.ClientSession(connector=connector, timeout=client_timeout) as session:
        tasks = [_check_single_site(session, semaphore, site, clean_user) for site in catalog]
        raw_results = await asyncio.gather(*tasks)

    found_profiles = [r for r in raw_results if r.get("found")]
    # Rank high-confidence & API-verified profiles first, then alphabetically.
    found_profiles.sort(
        key=lambda r: (
            0 if r.get("confidence") == "high" else 1,
            0 if r.get("verification") == "json_api" else 1,
            r.get("site", "").lower(),
        )
    )

    discovered_emails: set[str] = set()
    discovered_websites: set[str] = set()
    discovered_handles: set[str] = set()
    discovered_names: list[str] = []
    discovered_locations: list[str] = []
    discovered_avatars: list[str] = []
    seen_names: set[str] = set()
    seen_locs: set[str] = set()

    category_hits: Counter[str] = Counter()
    for p in found_profiles:
        category_hits[p["category"]] += 1
        meta = p.get("metadata") or {}
        piv = p.get("pivots") or {}

        for e in piv.get("emails") or []:
            discovered_emails.add(e)
        for w in piv.get("websites") or []:
            discovered_websites.add(w)
        for h in piv.get("handles") or []:
            if h != clean_user.lower():
                discovered_handles.add(h)

        ws = meta.get("website")
        if isinstance(ws, str) and ws.strip():
            if not ws.startswith(("http://", "https://")):
                ws = "https://" + ws.strip()
            discovered_websites.add(ws)

        dn = (meta.get("display_name") or "").strip()
        if dn and dn.lower() != clean_user.lower() and dn.lower() not in seen_names:
            seen_names.add(dn.lower())
            discovered_names.append(dn)

        loc = (meta.get("location") or "").strip()
        if loc and loc.lower() not in seen_locs:
            seen_locs.add(loc.lower())
            discovered_locations.append(loc)

        av = (meta.get("avatar_url") or "").strip()
        if av and av not in discovered_avatars:
            discovered_avatars.append(av)

    # Bonus keyless email mining from GitHub public commit events if GitHub matched
    if any(p.get("site") == "GitHub" for p in found_profiles):
        try:
            ev_url = f"https://api.github.com/users/{quote(clean_user, safe='-_.')}/events/public?per_page=15"
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=3.5)) as ev_sess:
                async with ev_sess.get(
                    ev_url,
                    headers={"User-Agent": "ShadowHorn-OSINT/1.2", "Accept": "application/vnd.github+json"},
                ) as ev_resp:
                    if ev_resp.status == 200:
                        events = await ev_resp.json(content_type=None)
                        if isinstance(events, list):
                            for ev in events:
                                if ev.get("type") != "PushEvent":
                                    continue
                                for c in (ev.get("payload") or {}).get("commits") or []:
                                    em = ((c.get("author") or {}).get("email") or "").strip().lower()
                                    if em and "@" in em and "noreply" not in em:
                                        discovered_emails.add(em)
        except Exception:
            pass

    elapsed = round(time.perf_counter() - started, 2)
    high_conf = sum(1 for p in found_profiles if p.get("confidence") == "high")

    return {
        "username": clean_user,
        "total_checked": len(catalog),
        "total_found": len(found_profiles),
        "high_confidence_found": high_conf,
        "elapsed_seconds": elapsed,
        "categories_breakdown": dict(sorted(category_hits.items())),
        "found_profiles": found_profiles,
        "pivots": {
            "emails": sorted(discovered_emails),
            "websites": sorted(discovered_websites)[:20],
            "handles": sorted(discovered_handles)[:20],
            "names": discovered_names[:10],
            "locations": discovered_locations[:10],
            "avatars": discovered_avatars[:8],
        },
        "errors_count": sum(1 for r in raw_results if r.get("error")),
    }


def hunt_username(
    username: str,
    categories: list[str] | None = None,
    concurrency: int = DEFAULT_CONCURRENCY,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Synchronous entry point for Flask routes and scripts."""
    return asyncio.run(
        hunt_username_async(
            username=username,
            categories=categories,
            concurrency=concurrency,
            timeout=timeout,
        )
    )
