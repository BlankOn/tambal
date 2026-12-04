#!/usr/bin/env python3
"""Tests for the HTML report: row order, CVE lists, filter panel and the
filter script's pure core.

Run with:  python3 -m unittest test_tambal_report -v
"""
import json
import os
import re
import shutil
import subprocess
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


NODE = shutil.which("node")
RUN_JS = ("const TF = require(process.argv[2]); const cases = JSON.parse(process.argv[3]);"
          "console.log(JSON.stringify(cases.map(([fn, args]) => TF[fn](...args))));")


@unittest.skipUnless(NODE, "node is not installed")
class FilterCoreTest(unittest.TestCase):
    """The pure part of FILTER_SCRIPT (query parsing, matching, facets, paging)."""

    def js(self, cases):
        body = tambal.FILTER_SCRIPT.strip()
        body = body[len("<script>"):-len("</script>")]
        with tempfile.TemporaryDirectory() as tmp:
            script = os.path.join(tmp, "filter.js")
            runner = os.path.join(tmp, "run.js")
            with open(script, "w") as fh:
                fh.write(body)
            with open(runner, "w") as fh:
                fh.write(RUN_JS)
            out = subprocess.run([NODE, runner, script, json.dumps(cases)],
                                 capture_output=True, text=True, check=True)
        return json.loads(out.stdout)

    @staticmethod
    def state(q="", sev=(), state=(), dsa=(), per="50", page=1):
        return {"q": q, "sel": {"sev": list(sev), "state": list(state), "dsa": list(dsa)},
                "per": per, "page": page}

    def test_parse_query_drops_invalid_values(self):
        st, = self.js([["parseQuery", ["?sev=urgent,high,critical&per=7&page=abc&dsa=has&state=bogus"]]])
        self.assertEqual(st, self.state(sev=["critical", "high"], dsa=["has"]))

    def test_parse_query_rejects_page_below_one(self):
        st, = self.js([["parseQuery", ["?page=0"]]])
        self.assertEqual(st["page"], 1)

    def test_parse_query_rejects_partially_numeric_page(self):
        got = self.js([["parseQuery", ["?page=2garbage"]], ["parseQuery", ["?page=2.8"]],
                       ["parseQuery", ["?page=+3"]], ["parseQuery", ["?page=3"]]])
        self.assertEqual([st["page"] for st in got], [1, 1, 1, 3])

    def test_query_round_trip_and_defaults(self):
        st = self.state(q="libstdc++", sev=["critical", "high"], state=["needs_sync"], per="all", page=2)
        qs, empty = self.js([["toQuery", [st]], ["toQuery", [self.state()]]])
        self.assertEqual(qs, "q=libstdc%2B%2B&sev=critical,high&state=needs_sync&per=all&page=2")
        self.assertEqual(empty, "")
        back, = self.js([["parseQuery", ["?" + qs]]])
        self.assertEqual(back, st)

    def test_matches_or_within_and_across_case_insensitive(self):
        row = {"pkg": "libstdc++", "sev": "high", "state": "needs_sync", "dsa": "none"}
        got = self.js([["matches", [row, self.state(sev=["critical", "high"])]],
                       ["matches", [row, self.state(sev=["high"], state=["no_fix"])]],
                       ["matches", [row, self.state(sev=["high"], state=["no_fix"]), "state"]],
                       ["matches", [row, self.state(q="LIBSTDC")]]])
        self.assertEqual(got, [True, False, True, True])

    def test_facet_counts_ignore_own_group(self):
        rows = [{"pkg": "a", "sev": "critical", "state": "no_fix", "dsa": "has"},
                {"pkg": "b", "sev": "high", "state": "needs_sync", "dsa": "none"},
                {"pkg": "c", "sev": "high", "state": "no_fix", "dsa": "none"}]
        counts, = self.js([["facetCounts", [rows, self.state(sev=["critical"], state=["needs_sync"])]]])
        self.assertEqual(counts["sev"]["critical"], 0)   # selected but now 0: the DOM layer keeps it enabled
        self.assertEqual(counts["sev"]["high"], 1)
        self.assertEqual(counts["state"]["no_fix"], 1)
        self.assertEqual(counts["dsa"], {"has": 0, "none": 0})

    def test_paginate_and_page_window(self):
        got = self.js([["paginate", [122, "50", 1]], ["paginate", [122, "50", 99]], ["paginate", [0, "50", 1]],
                       ["paginate", [122, "all", 2]], ["pageWindow", [1, 5]], ["pageWindow", [3, 5]],
                       ["pageWindow", [6, 12]], ["pageWindow", [1, 1]]])
        self.assertEqual(got, [{"page": 1, "pages": 3, "start": 0, "end": 50},
                               {"page": 3, "pages": 3, "start": 100, "end": 122},
                               {"page": 1, "pages": 1, "start": 0, "end": 0},
                               {"page": 1, "pages": 1, "start": 0, "end": 122},
                               [1, 2, "…", 5], [1, 2, 3, 4, 5], [1, "…", 5, 6, 7, "…", 12], [1]])


if __name__ == "__main__":
    unittest.main()
