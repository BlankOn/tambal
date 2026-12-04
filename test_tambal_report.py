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


class FilterPanelTest(unittest.TestCase):
    @staticmethod
    def chips(html, group):
        return re.findall(r'data-group="%s" data-value="([^"]+)" aria-pressed="false" disabled>'
                          r'[^<]*<span class="n">(\d+)</span>' % group, html)

    def test_image_mode_panel_has_three_rows_with_counts(self):
        html = render([image_finding("a", "Critical", "fixable_now"), image_finding("b", "Critical"),
                       image_finding("c", None, "no_fix")], dsa_map={})
        self.assertEqual(self.chips(html, "sev"), [("critical", "2"), ("high", "0"), ("medium", "0"),
                                                   ("low", "0"), ("unknown", "1")])
        self.assertEqual(self.chips(html, "state"), [("fixable_now", "1"), ("needs_sync", "1"), ("no_fix", "1")])
        self.assertEqual(self.chips(html, "dsa"), [("has", "0"), ("none", "3")])
        self.assertIn('class="fp-help"', html)
        self.assertIn("Sorted by severity, then status", html)

    def test_archive_mode_has_no_status_row(self):
        html = render([archive_finding("a", "High")], dsa_map={})
        self.assertEqual(self.chips(html, "state"), [])
        self.assertNotIn('class="fp-help"', html)
        self.assertIn('<span class="sort-note">Sorted by severity</span>', html)

    def test_dsa_counts_follow_the_dsa_map(self):
        findings = [image_finding("a", "High"), image_finding("b", "Low")]
        findings[1]["cves"][0]["id"] = "CVE-2026-99999"
        html = render(findings, dsa_map={"CVE-2026-00000": "DSA-1-1"})
        self.assertEqual(self.chips(html, "dsa"), [("has", "1"), ("none", "1")])
        self.assertIn('data-dsa="DSA-1-1"', html)

    def test_rows_use_the_responsive_table_layout(self):
        html = render([image_finding("a", "High")])
        self.assertIn('<table id="report" class="report">', html)
        for label in ("Package", "Status", "Severity", "Image version", "Archive version",
                      "Debian sid fix", "Advisory", "Details"):
            self.assertIn('data-label="%s"' % label, html)

    def test_no_dsa_row_without_dsa_data(self):
        self.assertEqual(self.chips(render([image_finding("a", "High")]), "dsa"), [])

    def test_old_controls_are_gone_and_new_ones_present(self):
        html = render([image_finding("a", "High")], dsa_map={})
        for old in ('id="filter-sev"', 'id="filter-state"', 'id="filter-dsa"',
                    'class="sev-badge', 'class="state-badge'):
            self.assertNotIn(old, html)
        for new in ('<html lang="en" class="no-js">', 'id="per-page"', '<option value="50" selected>50</option>',
                    '<option value="all">All</option>', 'id="pager"', 'id="empty-state"', 'id="result-count"',
                    'id="filter-clear"', 'aria-label="Search package"', '<label class="per-page">'):
            self.assertIn(new, html)

    def test_zero_findings_has_no_panel(self):
        html = render([])
        self.assertNotIn('<div class="filter-panel">', html)   # the CSS still mentions .filter-panel
        self.assertNotIn('<table id="report"', html)
        self.assertIn("up to date", html)   # render([]) is archive mode: "All source packages are up to date…"


if __name__ == "__main__":
    unittest.main()
