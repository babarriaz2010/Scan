import json
import unittest

from scanner.models import AuthContext, CheckResult, CheckStatus, ScanResult, ScanStatus


class ModelTests(unittest.TestCase):
    def make_result(self, **changes):
        values = dict(check_id="WEB-002", title="MIME sniffing protection",
                      resource="/catalog", auth_context=AuthContext.PUBLIC,
                      status=CheckStatus.PASS, explanation="Required header present",
                      evidence="nosniff")
        values.update(changes)
        return CheckResult(**values)

    def test_pass_api_contract(self):
        result = self.make_result().to_dict()
        self.assertEqual(result, {
            "check_id": "WEB-002", "title": "MIME sniffing protection",
            "resource": "/catalog", "auth_context": "public", "status": "pass",
            "evidence": "nosniff", "explanation": "Required header present",
            "remediation": "",
        })

    def test_failure_requires_severity_and_rationale(self):
        for fields in ({}, {"severity": "medium"}, {"rationale": "Missing protection"}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.make_result(status="fail", **fields)

    def test_completed_scan_can_contain_failed_check(self):
        failure = self.make_result(status="fail", severity="medium",
                                   rationale="Missing protection", evidence="Header absent")
        scan = ScanResult("test-id", ScanStatus.COMPLETED, (failure,))
        result = json.loads(json.dumps(scan.to_dict()))
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["results"][0]["status"], "fail")
        self.assertEqual(result["results"][0]["severity"], "medium")

    def test_duplicate_check_results_rejected(self):
        check = self.make_result()
        with self.assertRaises(ValueError):
            ScanResult("test-id", "completed", (check, check))

    def test_invalid_status_and_context_rejected(self):
        with self.assertRaises(ValueError):
            self.make_result(status="unknown")
        with self.assertRaises(ValueError):
            self.make_result(auth_context="guest")
