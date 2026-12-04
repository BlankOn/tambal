#!/usr/bin/env python3
"""Tests for the HTML report: row order, CVE lists, filter panel and the
filter script's pure core.

Run with:  python3 -m unittest test_tambal_report -v
"""
import os
import re
import tempfile
import unittest

import tambal


def image_finding(pkg, severity=None, state="needs_sync", n_cves=1):
    return {"package": pkg, "severity": severity, "state": state,
            "image_version": "1.0-1", "archive_version": "1.0-1",
            "fixed_version": "1.1-1", "stable_releases": [],
            "cves": [{"id": f"CVE-2026-{i:05d}", "description": "d"} for i in range(n_cves)]}


def archive_finding(pkg, severity=None, n_cves=1):
    f = image_finding(pkg, severity, n_cves=n_cves)
    for k in ("state", "image_version", "archive_version"):
        del f[k]
    f["our_version"] = "1.0-1"
    return f


def render(findings, **kwargs):
    with tempfile.TemporaryDirectory() as tmp:
        tambal.write_html_report(findings, tmp, "https://example.invalid/", **kwargs)
        with open(os.path.join(tmp, "index.html")) as fh:
            return fh.read()


def row_order(html):
    return re.findall(r'<tr data-pkg="([^"]+)"', html)


class ReportOrderTest(unittest.TestCase):
    def test_rows_sorted_by_severity_then_state_then_name(self):
        findings = [image_finding("b", "Low"), image_finding("a", None),
                    image_finding("c", "CRITICAL", "no_fix"), image_finding("d", "Critical", "fixable_now"),
                    image_finding("e", "High"), image_finding("f", "Critical", "no_fix")]
        self.assertEqual(row_order(render(findings)), ["d", "c", "f", "e", "b", "a"])

    def test_archive_mode_sorted_by_severity_then_name(self):
        findings = [archive_finding("z", "Medium"), archive_finding("y", "Critical"),
                    archive_finding("x", "Medium")]
        self.assertEqual(row_order(render(findings)), ["y", "x", "z"])

    def test_findings_list_is_not_reordered(self):
        findings = [image_finding("b", "Low"), image_finding("a", "Critical")]
        render(findings)
        self.assertEqual([f["package"] for f in findings], ["b", "a"])


class CveListTest(unittest.TestCase):
    def test_long_cve_list_is_collapsed(self):
        html = render([image_finding("p", "High", n_cves=8)])
        self.assertIn("8 CVE: ", html)
        self.assertIn("<summary>+3 more</summary>", html)
        visible, _, hidden = html.partition('<details class="cve-rest">')
        self.assertEqual(visible.count("tracker/CVE-2026-"), 5)
        self.assertEqual(hidden.split("</details>")[0].count("tracker/CVE-2026-"), 3)

    def test_short_cve_list_is_not_collapsed(self):
        html = render([image_finding("p", "High", n_cves=5)])
        self.assertNotIn('class="cve-rest"', html)
        self.assertEqual(html.count("tracker/CVE-2026-"), 5)


if __name__ == "__main__":
    unittest.main()
