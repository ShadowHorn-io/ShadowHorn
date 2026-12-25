import os
import sys
import unittest
from unittest.mock import MagicMock, patch

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import username_hunter as uh
import email_osint as eo
import github_collector as gh
import compromise_checker as cc
import reddit_collector as rc


class TestUsernameHunter(unittest.TestCase):
    def test_catalog_integrity_and_size(self):
        sites = uh.load_sites()
        self.assertGreaterEqual(len(sites), 115)
        seen = set()
        for site in sites:
            self.assertIn("name", site)
            self.assertIn("category", site)
            self.assertIn("url", site)
            self.assertIn("{u}", site["url"], f"Missing {{u}} in {site['name']}")
            self.assertIn(site.get("mode"), ("json_api", "html"))
            key = (site["name"], site["url"])
            self.assertNotIn(key, seen, f"Duplicate catalog entry: {key}")
            seen.add(key)

        summary = uh.get_catalog_summary()
        self.assertEqual(summary["total_sites"], len(sites))
        self.assertGreaterEqual(summary["api_backed_sites"], 25)
        self.assertIn("Security", summary["categories"])
        self.assertIn("Developer", summary["categories"])

    def test_validate_username(self):
        self.assertEqual(uh.validate_username("@furious-05"), "furious-05")
        self.assertEqual(uh.validate_username("  alice.dev_1 "), "alice.dev_1")
        for bad in ("", "   ", "../etc/passwd", "alice/bob", "user name", "-badstart"):
            with self.assertRaises(ValueError):
                uh.validate_username(bad)

    def test_evaluate_json_response(self):
        site = {
            "name": "GitHub",
            "mode": "json_api",
            "json_exists": "login",
            "fields": {"display_name": "name", "bio": "bio", "followers": "followers"},
        }
        found, meta = uh._evaluate_json_response(
            site, {"login": "alice", "name": "Alice Sec", "bio": "<b>Researcher</b>", "followers": 42}
        )
        self.assertTrue(found)
        self.assertEqual(meta["display_name"], "Alice Sec")
        self.assertEqual(meta["bio"], "Researcher")
        self.assertEqual(meta["followers"], 42)

        # List-first (GitLab style)
        gl_site = {"name": "GitLab", "json_list_first": True, "json_exists": "username", "fields": {"display_name": "name"}}
        self.assertEqual(uh._evaluate_json_response(gl_site, []), (False, {}))
        found_gl, meta_gl = uh._evaluate_json_response(gl_site, [{"username": "alice", "name": "Alice"}])
        self.assertTrue(found_gl)
        self.assertEqual(meta_gl["display_name"], "Alice")

        # Bool-true (TryHackMe style)
        thm_site = {"name": "TryHackMe", "json_bool_true": "success"}
        self.assertEqual(uh._evaluate_json_response(thm_site, {"success": False}), (False, {}))
        self.assertEqual(uh._evaluate_json_response(thm_site, {"success": True}), (True, {}))

    def test_evaluate_html_response_false_positive_rejection(self):
        site = {"name": "Example", "not_found": ["page not found", "404"]}
        valid_html = (
            '<html><head><title>alice (@alice)</title>'
            '<meta property="og:description" content="Security engineer at example.org">'
            '<meta property="og:image" content="https://cdn.example.org/a.png">'
            "</head><body>Welcome to alice profile</body></html>"
        )
        found, conf, meta = uh._evaluate_html_response(
            site, "alice", 200, "https://example.org/alice", valid_html
        )
        self.assertTrue(found)
        self.assertEqual(conf, "high")
        self.assertEqual(meta["display_name"], "alice (@alice)")
        self.assertEqual(meta["avatar_url"], "https://cdn.example.org/a.png")

        # Soft 404 redirect to /login must be rejected
        found_redir, _, _ = uh._evaluate_html_response(
            site, "alice", 200, "https://example.org/login?next=/alice", valid_html
        )
        self.assertFalse(found_redir)

        # 200 page with not_found marker must be rejected
        found_nf, _, _ = uh._evaluate_html_response(
            site, "alice", 200, "https://example.org/alice", "<html>Page Not Found for alice</html>"
        )
        self.assertFalse(found_nf)

        # Generic 200 homepage without username anywhere must be rejected
        found_generic, _, _ = uh._evaluate_html_response(
            site, "alice", 200, "https://example.org/alice", "<html><title>Welcome</title><body>Sign up today</body></html>"
        )
        self.assertFalse(found_generic)

    def test_extract_pivots(self):
        text = "Contact me at alice@sec.example or @alice_sec — blog https://alice.dev and https://schema.org/Person"
        piv = uh.extract_pivots_from_text(text)
        self.assertEqual(piv["emails"], ["alice@sec.example"])
        self.assertEqual(piv["handles"], ["alice_sec"])
        self.assertIn("https://alice.dev", piv["websites"])
        self.assertNotIn("https://schema.org/Person", piv["websites"])


class TestEmailOSINT(unittest.TestCase):
    def test_validate_and_classify(self):
        self.assertEqual(eo.validate_email("  Alice@Proton.ME "), "alice@proton.me")
        with self.assertRaises(ValueError):
            eo.validate_email("not-an-email")

        self.assertEqual(eo.classify_domain("gmail.com")["domain_type"], "consumer")
        self.assertTrue(eo.classify_domain("mailinator.com")["is_disposable"])
        self.assertEqual(eo.classify_domain("shadowhorn.io")["domain_type"], "custom_or_corporate")

    def test_detect_mx_provider(self):
        self.assertIn("Google Workspace", eo.detect_mx_provider(["10 aspmx.l.google.com."]))
        self.assertIn("Microsoft 365", eo.detect_mx_provider(["0 corp-com.mail.protection.outlook.com."]))
        self.assertEqual(eo.detect_mx_provider(["10 mail.protonmail.ch."]), "Proton Mail")

    def test_parse_hkp_index(self):
        sample = (
            "info:1:1\n"
            "pub:ABCDEF1234567890:1:4096:1700000000::\n"
            "uid:Alice%20Researcher%20%3Calice@corp.example%3E:1700000000::\n"
            "uid:Alice%20Personal%20%3Calice.alt@proton.me%3E:1700000001::\n"
        )
        keys = eo.parse_hkp_index(sample)
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0]["fingerprint"], "ABCDEF1234567890")
        self.assertIn("alice@corp.example", keys[0]["emails"])
        self.assertIn("alice.alt@proton.me", keys[0]["emails"])

    def test_compute_email_risk(self):
        score_clean, lvl_clean = eo.compute_email_risk(
            {"is_disposable": False},
            {"has_mx": True, "dmarc_policy": "reject"},
            {"breach_count": 0},
            {"compromised": False},
        )
        self.assertEqual((score_clean, lvl_clean), (0, "CLEAN"))

        score_crit, lvl_crit = eo.compute_email_risk(
            {"is_disposable": False},
            {"has_mx": True, "dmarc_policy": "none"},
            {"breach_count": 4},
            {"compromised": True},
        )
        self.assertGreaterEqual(score_crit, 70)
        self.assertEqual(lvl_crit, "CRITICAL")


class TestCollectorUpgrades(unittest.TestCase):
    @patch("github_collector.safe_get")
    def test_github_commit_email_mining_skips_noreply(self, mock_get):
        mock_get.return_value = (
            [
                {
                    "type": "PushEvent",
                    "payload": {
                        "commits": [
                            {"author": {"name": "Alice", "email": "12345+alice@users.noreply.github.com"}},
                            {"author": {"name": "Alice Real", "email": "Alice@Corp.Example"}},
                        ]
                    },
                }
            ],
            None,
            0,
        )
        intel, warn, wait = gh.collect_commit_emails("alice", "")
        self.assertIsNone(warn)
        self.assertEqual(intel["emails"], ["alice@corp.example"])
        self.assertIn("Alice Real", intel["author_names"])

    def test_compromise_score_with_xposedornot(self):
        score, status = cc.compute_score(
            {"comb_leaks_found": 0},
            {"total_user_services": 0, "stealers": []},
            {"breach_count": 4},
        )
        self.assertEqual(score, 32)
        self.assertEqual(status, "AT RISK")

    def test_reddit_links_and_timezone_inference(self):
        links = rc.extract_external_links(
            "Check https://alice.dev/blog and https://www.reddit.com/r/netsec"
        )
        self.assertEqual(links, ["https://alice.dev/blog"])

        posts = [{"subreddit": "netsec", "timestamp": f"2026-12-01 {h:02d}:15:00"} for h in (14, 15, 16, 17, 18, 19)]
        metrics = rc.analyze_activity(posts, [])
        self.assertIsNotNone(metrics["inferred_timezone"])
        self.assertIn("UTC", metrics["inferred_timezone"])


if __name__ == "__main__":
    unittest.main()
