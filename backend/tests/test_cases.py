import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from cases import (  # noqa: E402
    create_case,
    delete_case,
    get_case,
    list_cases,
    render_case_html,
    render_case_markdown,
    update_case,
)


class _FakeCursor:
    def __init__(self, docs):
        self._docs = list(docs)

    def sort(self, key, direction):
        self._docs.sort(key=lambda d: d.get(key) or "", reverse=(direction < 0))
        return self

    def limit(self, n):
        self._docs = self._docs[:n]
        return self

    def __iter__(self):
        return iter(self._docs)


class _FakeDeleteResult:
    def __init__(self, count):
        self.deleted_count = count


class _FakeCollection:
    def __init__(self):
        self.docs = []

    def insert_one(self, doc):
        self.docs.append(dict(doc))

    def find(self, filt, projection=None):
        matched = []
        for d in self.docs:
            if all(d.get(k) == v for k, v in (filt or {}).items()):
                if projection:
                    matched.append({k: d.get(k) for k, inc in projection.items() if inc})
                else:
                    matched.append(dict(d))
        return _FakeCursor(matched)

    def find_one(self, filt, projection=None):
        for d in self.docs:
            if all(d.get(k) == v for k, v in (filt or {}).items()):
                return dict(d)
        return None

    def update_one(self, filt, update):
        for d in self.docs:
            if all(d.get(k) == v for k, v in (filt or {}).items()):
                d.update(update.get("$set") or {})
                return

    def delete_one(self, filt):
        before = len(self.docs)
        self.docs = [d for d in self.docs if not all(d.get(k) == v for k, v in (filt or {}).items())]
        return _FakeDeleteResult(before - len(self.docs))


class TestPersistentCases(unittest.TestCase):
    def setUp(self):
        self.col = _FakeCollection()

    def test_create_list_get_update_delete_lifecycle(self):
        created = create_case(
            self.col,
            {
                "title": "Actor Investigation: torvalds",
                "description": "Initial pivot from handle",
                "severity": "high",
                "tags": ["OSINT", "Linux", "osint"],
                "nodes": [
                    {"data": {"id": "root-1", "label": "@torvalds", "effType": "root", "isRoot": True}, "position": {"x": 10, "y": 20}},
                    {"data": {"id": "em-1", "label": "torvalds@linux-foundation.org", "effType": "email"}},
                ],
                "edges": [{"data": {"id": "e1", "source": "root-1", "target": "em-1", "relationship": "mined email"}}],
                "trail": [{"time": "12:00:00", "action": "username hunt", "target": "torvalds", "summary": "+2 nodes"}],
            },
        )
        self.assertTrue(created["id"].startswith("case_"))
        self.assertEqual(created["node_count"], 2)
        self.assertEqual(created["edge_count"], 1)
        self.assertEqual(created["tags"], ["osint", "linux"])

        fetched = get_case(self.col, created["id"])
        self.assertEqual(fetched["title"], "Actor Investigation: torvalds")
        self.assertEqual(len(fetched["nodes"]), 2)

        updated = update_case(self.col, created["id"], {"status": "in_progress", "notes": "Verified PGP key."})
        self.assertEqual(updated["status"], "in_progress")
        self.assertEqual(updated["notes"], "Verified PGP key.")

        listed = list_cases(self.col, status="in_progress", query="torvalds")
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["id"], created["id"])

        self.assertTrue(delete_case(self.col, created["id"]))
        self.assertIsNone(get_case(self.col, created["id"]))

    def test_validation_rejects_empty_title_and_invalid_severity(self):
        with self.assertRaises(ValueError):
            create_case(self.col, {"title": "   "})
        with self.assertRaises(ValueError):
            create_case(self.col, {"title": "Valid", "severity": "super-critical"})

    def test_html_report_escapes_xss_and_renders_entities(self):
        c = create_case(
            self.col,
            {
                "title": "Case <script>alert(1)</script>",
                "notes": "<b>unsafe</b> note",
                "severity": "critical",
                "nodes": [
                    {
                        "data": {
                            "id": "cve-1",
                            "label": "CVE-2021-44228",
                            "effType": "cve",
                            "url": "javascript:alert(1)",
                            "description": "<img src=x onerror=alert(1)>",
                        }
                    }
                ],
                "edges": [],
            },
        )
        html_out = render_case_html(c)
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertNotIn('href="javascript:alert(1)"', html_out)
        self.assertIn("CVE-2021-44228", html_out)

        md_out = render_case_markdown(c)
        self.assertIn("# ShadowHorn Case Report:", md_out)
        self.assertIn("CVE-2021-44228", md_out)


if __name__ == "__main__":
    unittest.main()
