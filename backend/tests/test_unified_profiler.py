import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from unified_profiler import (  # noqa: E402
    compute_unified_correlation,
    detect_profile_target,
    render_profile_html,
)


class TestUnifiedProfiler(unittest.TestCase):
    def test_detect_profile_target_variants(self):
        self.assertEqual(detect_profile_target("@torvalds"), ("torvalds", "username"))
        self.assertEqual(detect_profile_target("alice@example.com"), ("alice@example.com", "email"))
        self.assertEqual(detect_profile_target("https://nmap.org/docs"), ("nmap.org", "domain"))
        self.assertEqual(detect_profile_target("1[.]1[.]1[.]1"), ("1.1.1.1", "ip"))

    def test_compute_unified_correlation_keyless_and_api_modes(self):
        corr = compute_unified_correlation(
            target="torvalds",
            target_type="username",
            username_report={
                "username": "torvalds",
                "found_profiles": [
                    {"site": "GitHub", "category": "Developer", "url": "https://github.com/torvalds", "verification": "json_api", "metadata": {"display_name": "Linus Torvalds"}},
                ],
                "pivots": {"emails": ["torvalds@linux-foundation.org"], "websites": ["https://kernel.org"], "locations": ["Portland, OR"], "names": ["Linus Torvalds"]},
            },
            email_reports=[
                {
                    "email": "torvalds@linux-foundation.org",
                    "domain_info": {"domain": "linux-foundation.org", "domain_type": "custom_or_corporate"},
                    "dns_security": {"has_spf": True, "dmarc_policy": "reject"},
                    "breaches": {"breaches": [{"name": "TestBreach"}]},
                    "hudsonrock": {"compromised": False},
                    "github": {"accounts": [{"username": "torvalds"}]},
                    "pgp": {"alternate_emails": []},
                }
            ],
            domain_reports=[
                {
                    "target": "kernel.org",
                    "target_type": "domain",
                    "summary": {
                        "resolved_ips": ["139.178.84.217"],
                        "open_ports": [22, 80, 443],
                        "cves": ["CVE-2021-44228"],
                        "technologies": ["Fastly"],
                        "subdomains_count": 12,
                        "http_security_grade": "A",
                    },
                    "asn": [{"ip": "139.178.84.217", "asn": "AS54113", "org": "Fastly"}],
                    "live_hosts": [],
                }
            ],
            cti_reports=[
                {
                    "ioc": "CVE-2021-44228",
                    "threat_score": {"score": 100, "severity": "critical"},
                    "sources": {"cisa_kev": {"in_kev": True}},
                }
            ],
            api_keys={"virusTotal": "demo-key", "github": "ghp_test"},
        )
        self.assertEqual(corr["risk_level"], "CRITICAL")
        self.assertEqual(corr["risk_score"], 100)
        self.assertIn("torvalds@linux-foundation.org", corr["entities"]["emails"])
        self.assertIn("kernel.org", corr["entities"]["domains"])
        self.assertIn("CVE-2021-44228", corr["entities"]["kev_cves"])
        self.assertEqual(corr["sources_mode"]["mode"], "hybrid_api_enriched")
        self.assertIn("VirusTotal API", corr["sources_mode"]["api_keys_active"])
        self.assertIn("GitHub Token", corr["sources_mode"]["api_keys_active"])

    def test_render_profile_html_escapes_xss(self):
        html_out = render_profile_html({
            "target": "<script>alert(1)</script>",
            "target_type": "username",
            "created_at": "2026-12-25T00:00:00Z",
            "ai_assessment": "<b>Safe</b> summary",
            "correlation": {
                "risk_level": "LOW",
                "risk_score": 10,
                "risk_factors": [],
                "recommendations": ["Monitor"],
                "entities": {"accounts_total": 0, "domains": [], "ips": [], "open_ports": [], "cves_total": 0, "breaches": []},
                "accounts": [],
                "sources_mode": {"api_keys_active": []},
            },
        })
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)


if __name__ == "__main__":
    unittest.main()
