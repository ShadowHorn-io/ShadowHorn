import os
import sys
import unittest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import domain_recon as dr


class TestDomainRecon(unittest.TestCase):
    def test_normalize_target_domains_urls_emails_and_ips(self):
        self.assertEqual(dr.normalize_target("Example.COM."), ("example.com", "domain"))
        self.assertEqual(dr.normalize_target("https://www.example.com:443/login?a=1"), ("www.example.com", "domain"))
        self.assertEqual(dr.normalize_target("alice@shadowhorn.io"), ("shadowhorn.io", "domain"))
        self.assertEqual(dr.normalize_target("1.1.1.1"), ("1.1.1.1", "ip"))
        self.assertEqual(dr.normalize_target("2606:4700:4700::1111"), ("2606:4700:4700::1111", "ip"))

        # Reject private/loopback/invalid targets (SSRF protection)
        for bad in ("", "127.0.0.1", "10.0.0.1", "192.168.1.5", "::1", "not a domain", "http://localhost/admin"):
            with self.assertRaises(ValueError):
                dr.normalize_target(bad)

    def test_is_valid_subdomain_of(self):
        self.assertTrue(dr.is_valid_subdomain_of("api.example.com", "example.com"))
        self.assertTrue(dr.is_valid_subdomain_of("*.dev.example.com", "example.com"))
        self.assertFalse(dr.is_valid_subdomain_of("example.com", "example.com"))
        self.assertFalse(dr.is_valid_subdomain_of("notexample.com", "example.com"))
        self.assertFalse(dr.is_valid_subdomain_of("foo.example.com.evil.org", "example.com"))

    def test_grade_security_headers(self):
        strong = dr.grade_security_headers({
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
            "Server": "nginx",
        })
        self.assertEqual(strong["grade"], "A")
        self.assertEqual(strong["score"], 100)
        self.assertEqual(strong["missing"], [])

        weak = dr.grade_security_headers({"Server": "Apache/2.4"})
        self.assertEqual(weak["grade"], "F")
        self.assertEqual(weak["score"], 0)
        self.assertEqual(len(weak["missing"]), 6)

    def test_parse_rdap_domain_and_ip(self):
        sample_domain = {
            "events": [
                {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2028-01-01T00:00:00Z"},
            ],
            "entities": [
                {
                    "roles": ["registrar"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Cloudflare, Inc."]]],
                }
            ],
            "nameservers": [{"ldhName": "NS1.EXAMPLE.COM."}, {"ldhName": "ns2.example.com"}],
            "status": ["client transfer prohibited"],
        }
        parsed = dr.parse_rdap_domain(sample_domain)
        self.assertTrue(parsed["found"])
        self.assertEqual(parsed["registrar"], "Cloudflare, Inc.")
        self.assertEqual(parsed["created"], "2020-01-01T00:00:00Z")
        self.assertEqual(parsed["nameservers"], ["ns1.example.com", "ns2.example.com"])

        sample_ip = {"handle": "NET-1-1-1-0-1", "name": "APNIC-LABS", "country": "AU", "ipVersion": "v4"}
        parsed_ip = dr.parse_rdap_ip(sample_ip)
        self.assertTrue(parsed_ip["found"])
        self.assertEqual(parsed_ip["name"], "APNIC-LABS")


if __name__ == "__main__":
    unittest.main()
