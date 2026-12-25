#!/usr/bin/env python3
"""
GitHub OSINT Collector (Flask + React Ready Version)
Usage: collect_osint(username, token)
"""

import time
import json
import logging
import requests
from pathlib import Path
from datetime import datetime

BASE = "https://api.github.com"
PER_PAGE = 100

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

# -----------------------------
# OSINT Results Folder
# -----------------------------
OSINT_RESULTS_DIR = Path("osint_results")
OSINT_RESULTS_DIR.mkdir(exist_ok=True)

# -----------------------------
# Auth + Request Helper
# -----------------------------
def get_auth_headers(token):
    headers = {
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": "ShadowHorn-OSINT/1.2 (+https://github.com/ShadowHorn-io/ShadowHorn)",
    }
    if token:
        headers["Authorization"] = f"token {token}"
    return headers


def safe_get(url, token, params=None):
    headers = get_auth_headers(token)
    try:
        resp = requests.get(url, headers=headers, params=params, timeout=15)
    except requests.RequestException as exc:
        logging.error(f"Request error for {url}: {exc}")
        return {}, f"Request error: {exc}", 0

    if resp.status_code == 200:
        return resp.json(), None, 0

    # Handle rate limit
    if resp.status_code == 403 and "X-RateLimit-Reset" in resp.headers:
        reset_time = int(resp.headers["X-RateLimit-Reset"])
        wait = max(reset_time - int(time.time()), 0)
        warning = f"GitHub rate limit reached. Try again in {wait} seconds."
        logging.warning(warning)
        return {}, warning, wait

    logging.error(f"Request failed: {resp.status_code} {resp.text}")
    return {}, f"Request failed: {resp.status_code}", 0


# -----------------------------
# OSINT Modules
# -----------------------------
def collect_user(username, token):
    data, warning, wait = safe_get(f"{BASE}/users/{username}", token)
    fields = [
        "login", "id", "name", "avatar_url", "html_url", "bio",
        "company", "blog", "location", "email", "twitter_username",
        "public_repos", "followers", "following",
        "created_at", "updated_at"
    ]
    return {k: data.get(k) for k in fields if k in data}, warning, wait


def collect_top_repos(username, token):
    url = f"{BASE}/users/{username}/repos"
    params = {"sort": "updated", "per_page": 15}
    repos, warning, wait = safe_get(url, token, params)
    result = []
    for r in repos or []:
        result.append({
            "name": r.get("name"),
            "html_url": r.get("html_url"),
            "description": r.get("description"),
            "language": r.get("language"),
            "created_at": r.get("created_at"),
            "updated_at": r.get("updated_at"),
            "stargazers_count": r.get("stargazers_count"),
            "forks_count": r.get("forks_count")
        })
    return result, warning, wait


def collect_commit_emails(username, token):
    """Mine public PushEvent commits for real author emails and display names."""
    events, warning, wait = safe_get(
        f"{BASE}/users/{username}/events/public", token, params={"per_page": 100}
    )
    emails = set()
    author_names = set()
    if isinstance(events, list):
        for ev in events:
            if ev.get("type") != "PushEvent":
                continue
            commits = (ev.get("payload") or {}).get("commits") or []
            for commit in commits:
                author = commit.get("author") or {}
                em = (author.get("email") or "").strip().lower()
                name = (author.get("name") or "").strip()
                if em and "users.noreply.github.com" not in em and "@" in em:
                    emails.add(em)
                if name:
                    author_names.add(name)
    return {
        "emails": sorted(emails),
        "author_names": sorted(author_names)[:15],
    }, warning, wait


def collect_gpg_and_ssh_keys(username, token):
    """Inspect public GPG keys (often exposing real emails) and SSH key count."""
    gpg_raw, w1, wait1 = safe_get(f"{BASE}/users/{username}/gpg_keys", token)
    ssh_raw, w2, wait2 = safe_get(f"{BASE}/users/{username}/keys", token)

    gpg_emails = set()
    gpg_key_ids = []
    if isinstance(gpg_raw, list):
        for k in gpg_raw:
            if k.get("key_id"):
                gpg_key_ids.append(k["key_id"])
            for em_obj in k.get("emails") or []:
                em = (em_obj.get("email") or "").strip().lower()
                if em and "users.noreply.github.com" not in em:
                    gpg_emails.add(em)

    ssh_count = len(ssh_raw) if isinstance(ssh_raw, list) else 0
    warning = w1 or w2
    return {
        "gpg_key_ids": gpg_key_ids,
        "gpg_emails": sorted(gpg_emails),
        "ssh_key_count": ssh_count,
    }, warning, max(wait1, wait2)


def collect_gists(username, token):
    raw, warning, wait = safe_get(f"{BASE}/users/{username}/gists", token, params={"per_page": 10})
    gists = []
    if isinstance(raw, list):
        for g in raw:
            gists.append({
                "id": g.get("id"),
                "description": g.get("description"),
                "html_url": g.get("html_url"),
                "files": list((g.get("files") or {}).keys())[:5],
                "created_at": g.get("created_at"),
            })
    return gists, warning, wait


def collect_followers_sample(username, token):
    url = f"{BASE}/users/{username}/followers"
    params = {"per_page": 10}
    data, warning, wait = safe_get(url, token, params)
    return [{"login": f.get("login"), "html_url": f.get("html_url")} for f in data], warning, wait


def collect_following_sample(username, token):
    url = f"{BASE}/users/{username}/following"
    params = {"per_page": 10}
    data, warning, wait = safe_get(url, token, params)
    return [{"login": f.get("login"), "html_url": f.get("html_url")} for f in data], warning, wait


def collect_orgs(username, token):
    data, warning, wait = safe_get(f"{BASE}/users/{username}/orgs", token)
    return [{"login": o.get("login"), "html_url": o.get("html_url")} for o in data], warning, wait


# -----------------------------
# MASTER AGGREGATOR
# -----------------------------
def collect_osint(username, token):
    logging.info(f"Collecting GitHub OSINT for: {username}")
    result = {}
    warnings = []
    max_wait = 0

    user_data, warning, wait = collect_user(username, token)
    result["user"] = user_data
    if warning:
        warnings.append(warning)
        max_wait = max(max_wait, wait)

    repos_data, warning, wait = collect_top_repos(username, token)
    result["repos"] = repos_data
    if warning:
        warnings.append(warning)
        max_wait = max(max_wait, wait)

    followers, warning, wait = collect_followers_sample(username, token)
    result["followers_sample"] = followers
    if warning:
        warnings.append(warning)
        max_wait = max(max_wait, wait)

    following, warning, wait = collect_following_sample(username, token)
    result["following_sample"] = following
    if warning:
        warnings.append(warning)
        max_wait = max(max_wait, wait)

    orgs, warning, wait = collect_orgs(username, token)
    result["orgs"] = orgs
    if warning:
        warnings.append(warning)
        max_wait = max(max_wait, wait)

    commit_intel, warning, wait = collect_commit_emails(username, token)
    result["commit_intel"] = commit_intel
    if warning:
        warnings.append(warning)
        max_wait = max(max_wait, wait)

    key_intel, warning, wait = collect_gpg_and_ssh_keys(username, token)
    result["keys"] = key_intel
    if warning:
        warnings.append(warning)
        max_wait = max(max_wait, wait)

    gists, warning, wait = collect_gists(username, token)
    result["gists"] = gists
    if warning:
        warnings.append(warning)
        max_wait = max(max_wait, wait)

    # Aggregate all discovered emails & top programming languages
    all_emails = set(commit_intel.get("emails") or []) | set(key_intel.get("gpg_emails") or [])
    if user_data.get("email"):
        all_emails.add(str(user_data["email"]).strip().lower())
    result["discovered_emails"] = sorted(all_emails)

    lang_counts = {}
    for r in repos_data:
        lang = r.get("language")
        if lang:
            lang_counts[lang] = lang_counts.get(lang, 0) + 1
    result["top_languages"] = sorted(lang_counts.items(), key=lambda kv: -kv[1])[:8]

    return {"data": result, "warnings": warnings, "wait_seconds": max_wait}


# -----------------------------
# Save JSON to osint_results
# -----------------------------
def save_github_result(username, data):
    # Remove previous files
    for old_file in OSINT_RESULTS_DIR.glob(f"{username}_GitHub_*.json"):
        try:
            old_file.unlink()
        except Exception as e:
            logging.warning(f"Failed to delete old file {old_file}: {e}")

    # Save new file
    timestamp = int(datetime.utcnow().timestamp())
    file_path = OSINT_RESULTS_DIR / f"{username}_GitHub_{timestamp}.json"
    try:
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        logging.info(f"Saved GitHub OSINT for {username} → {file_path}")
    except Exception as e:
        logging.error(f"Failed to save GitHub OSINT: {e}")
    return file_path


# -----------------------------
# CLI test mode
# -----------------------------
if __name__ == "__main__":
    import sys

    if len(sys.argv) < 3:
        print("Usage: python3 github_collector.py <username> <token>")
        exit(1)

    username = sys.argv[1]
    token = sys.argv[2]

    result = collect_osint(username, token)
    save_github_result(username, result)

    print(f"✔️ GitHub OSINT saved in osint_results folder")
    if result["warnings"]:
        print("⚠ Warnings:")
        for w in result["warnings"]:
            print(" -", w)
