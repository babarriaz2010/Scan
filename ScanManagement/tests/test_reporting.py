import csv
import io
import unittest
from html.parser import HTMLParser

from scanner.models import AuthContext, CheckResult, CheckStatus, ScanResult, ScanStatus
from scanner.reporting import CSV_FIELDS, csv_safe_cell, generate_csv_report, generate_html_report


def sample_scan(status=ScanStatus.COMPLETED):
    passed = CheckResult("WEB-001", "Framing protection", "/catalog", AuthContext.PUBLIC,
                         CheckStatus.PASS, "Restriction present", "frame-ancestors 'none'")
    failed = CheckResult("WEB-003", "Session cookie HttpOnly", "/login", AuthContext.ANALYST,
                         CheckStatus.FAIL, "Missing protection", "HttpOnly absent", "Set HttpOnly", "medium", "Script may read cookie")
    return ScanResult("sample-id", status, (passed, failed), 2)


class ReportParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.text = []
        self.tags = []

    def handle_data(self, data):
        self.text.append(data)

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)


class ReportingTests(unittest.TestCase):
    def test_csv_matches_api_contract_and_row_count(self):
        snapshot = sample_scan()
        data = snapshot.to_dict()
        reader = csv.DictReader(io.StringIO(generate_csv_report(snapshot)))
        rows = list(reader)
        self.assertEqual(tuple(reader.fieldnames), CSV_FIELDS)
        self.assertEqual(len(rows), len(data["results"]))
        for row, finding in zip(rows, data["results"]):
            self.assertEqual(row["scan_id"], data["scan_id"])
            self.assertEqual(row["scan_status"], data["status"])
            self.assertEqual(row["total_checks"], str(data["total_checks"]))
            for key in CSV_FIELDS[3:]:
                self.assertEqual(row[key], finding.get(key, ""))

    def test_html_contains_the_shared_result_fields(self):
        snapshot = sample_scan()
        parser = ReportParser()
        parser.feed(generate_html_report(snapshot))
        content = " ".join(parser.text)
        self.assertIn(snapshot.scan_id, content)
        self.assertIn(snapshot.status.value, content)
        for finding in snapshot.to_dict()["results"]:
            for value in finding.values():
                self.assertIn(value, content)
        self.assertNotIn("script", parser.tags)
        self.assertNotIn("link", parser.tags)

    def test_csv_formula_prefixes_neutralized(self):
        values = ('=1+1', '+1', '-1', '@SUM(1)', '  =1+1', '\tplain', '\rplain', '\nplain',
                  '\ufeff=1+1', '\u200b+1', '＝1+1', '＋1', '－1', '＠SUM(1)')
        for value in values:
            with self.subTest(value=value):
                self.assertEqual(csv_safe_cell(value), "'" + value)
        for value in ("ordinary evidence", "HTTP 200", "", "  plain", "no-store", "/catalog"):
            self.assertEqual(csv_safe_cell(value), value)

    def test_csv_protection_applies_to_all_cells_and_quotes_separators(self):
        finding = CheckResult("WEB-001", "=1+1", "/catalog", AuthContext.PUBLIC,
                              CheckStatus.FAIL, '+"quoted", line\nnext', "\t=1+1",
                              "@SUM(1)", "medium", "-test")
        snapshot = ScanResult("=test", ScanStatus.COMPLETED, (finding,), 1)
        rows = list(csv.DictReader(io.StringIO(generate_csv_report(snapshot))))
        self.assertEqual(len(rows), 1)
        row = rows[0]
        for key, value in (("scan_id", "=test"), ("title", finding.title), ("evidence", finding.evidence),
                           ("explanation", finding.explanation), ("remediation", finding.remediation), ("rationale", finding.rationale)):
            self.assertEqual(row[key], "'" + value)

    def test_html_escapes_every_untrusted_value(self):
        payload = '<script>alert("test")</script>'
        finding = CheckResult("WEB-001", payload, "/<img src=x>", AuthContext.PUBLIC,
                              CheckStatus.FAIL, payload, payload, payload, "medium", payload)
        snapshot = ScanResult(payload, ScanStatus.COMPLETED, (finding,), 1)
        html = generate_html_report(snapshot)
        self.assertNotIn(payload, html)
        self.assertNotIn("<img src=x>", html)
        self.assertIn("&lt;script&gt;", html)
        parser = ReportParser()
        parser.feed(html)
        self.assertNotIn("script", parser.tags)
        self.assertNotIn("img", parser.tags)

    def test_partial_and_failed_reports_preserve_all_results(self):
        for status in (ScanStatus.PARTIAL, ScanStatus.FAILED):
            with self.subTest(status=status):
                finding = CheckResult("WEB-001", "Framing protection", "/catalog", AuthContext.PUBLIC,
                                      CheckStatus.ERROR, "Request timed out")
                snapshot = ScanResult("sample-id", status, (finding,), 1)
                rows = list(csv.DictReader(io.StringIO(generate_csv_report(snapshot))))
                self.assertEqual(rows[0]["scan_status"], status.value)
                self.assertEqual(rows[0]["status"], "error")
                self.assertIn("Request timed out", generate_html_report(snapshot))

    def test_pending_scan_cannot_be_exported(self):
        for status in (ScanStatus.QUEUED, ScanStatus.RUNNING):
            for generator in (generate_csv_report, generate_html_report):
                with self.subTest(status=status, generator=generator.__name__), self.assertRaises(ValueError):
                    generator(ScanResult("sample-id", status, (), 4))
