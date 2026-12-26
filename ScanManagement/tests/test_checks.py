import json
import unittest
from unittest.mock import Mock

import requests

from scanner.auth import AuthResult, AuthState
from scanner.checks import (
    check_web001, check_web002, check_web003, check_web004,
    check_web005, check_web006, check_web007, check_web008,
)
from scanner.checks.common import result
from scanner.config import LoginSettings, ResourcePaths, ScanConfig
from scanner.http_client import CookieAttributes, HttpResponse
from scanner.models import AuthContext, CheckStatus


def response(status=200, headers=None, body=None, *, html=False, invalid_json=False):
    raw = requests.Response()
    raw.status_code = status
    raw.headers["Content-Type"] = "text/html" if html else "application/json"
    raw.headers.update(headers or {})
    raw._content = b"<html>unexpected</html>" if invalid_json or html else json.dumps(body).encode()
    raw._content_consumed = True
    return HttpResponse(raw)


def verified(role=AuthContext.ANALYST, cookies=()):
    return AuthResult(role, AuthState.VERIFIED, "Verified", Mock(), cookies)


class SecurityCheckTests(unittest.TestCase):
    def setUp(self):
        self.config = ScanConfig("http://127.0.0.1:8081")
        self.analyst = verified()
        self.admin = verified(AuthContext.ADMIN)

    def assert_status(self, finding, expected):
        self.assertEqual(finding.status.value, expected, finding.explanation)
        if expected == "fail":
            self.assertTrue(finding.severity and finding.rationale and finding.remediation)

    def test_web001_framing_policies(self):
        cases = (
            ({"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'"}, "pass"),
            ({"Content-Security-Policy": "FRAME-ANCESTORS 'self'"}, "pass"),
            ({"Content-Security-Policy": "frame-ancestors https://trusted.invalid"}, "pass"),
            ({"Content-Security-Policy": "frame-ancestors *; frame-ancestors 'none'"}, "fail"),
            ({"Content-Security-Policy": "frame-ancestors *, frame-ancestors 'none'"}, "pass"),
            ({"Content-Security-Policy": "frame-ancestors https:"}, "fail"),
            ({"Content-Security-Policy": "frame-ancestors *", "X-Frame-Options": "DENY"}, "fail"),
            ({"Content-Security-Policy": "frame-ancestors 'none' *"}, "fail"),
            ({"Content-Security-Policy-Report-Only": "frame-ancestors 'none'"}, "fail"),
            ({"Content-Security-Policy": "default-src 'none'"}, "fail"),
            ({"X-Frame-Options": " deny "}, "pass"),
            ({"X-Frame-Options": "SAMEORIGIN"}, "pass"),
            ({"X-Frame-Options": "ALLOW-FROM https://trusted.invalid"}, "fail"),
            ({"X-Frame-Options": "DENY, SAMEORIGIN"}, "fail"),
            ({"Content-Security-Policy": "frame-ancestors 'unexpected'"}, "inconclusive"),
            ({}, "fail"),
        )
        for headers, expected in cases:
            with self.subTest(headers=headers):
                finding = check_web001(self.config, response(headers=headers, html=True))
                self.assert_status(finding, expected)
                self.assertTrue(finding.evidence)

    def test_web002_mime_header(self):
        for value, expected in (("nosniff", "pass"), (" NoSnIfF ", "pass"), ("sniff", "fail"),
                                ("nosniff, other", "fail"), (None, "fail"), ("", "fail")):
            with self.subTest(value=value):
                headers = {} if value is None else {"X-Content-Type-Options": value}
                self.assert_status(check_web002(self.config, response(headers=headers, html=True)), expected)

    def test_catalog_missing_or_unexpected_response_is_inconclusive(self):
        for check in (check_web001, check_web002):
            for res in (response(404, html=True), response(410), response(500, html=True), response(200), response(204, html=True)):
                with self.subTest(check=check.__name__, status=res.status_code):
                    self.assert_status(check(self.config, res), "inconclusive")

    def test_web003_cookie_httponly(self):
        for flag, expected in ((True, "pass"), (False, "fail")):
            auth = verified(cookies=(CookieAttributes(flag, "lax"),))
            self.assert_status(check_web003(self.config, auth), expected)

    def test_web004_cookie_samesite(self):
        for value, expected in (("lax", "pass"), ("strict", "pass"), ("none", "fail"), ("", "fail"), ("invalid", "fail")):
            with self.subTest(value=value):
                auth = verified(cookies=(CookieAttributes(True, value),))
                self.assert_status(check_web004(self.config, auth), expected)

    def test_cookie_checks_require_verified_analyst_and_observed_attributes(self):
        denied = AuthResult(AuthContext.ANALYST, AuthState.INCONCLUSIVE, "Login failed")
        conflicting = verified(cookies=(CookieAttributes(True, "lax"), CookieAttributes(False, "none")))
        for check in (check_web003, check_web004):
            for auth in (None, denied, self.admin, self.analyst, conflicting):
                with self.subTest(check=check.__name__, auth=auth):
                    self.assert_status(check(self.config, auth), "inconclusive")

    def test_web005_requires_denial_or_protected_data(self):
        for status, body, expected in (
            (401, {"error": "authentication_required"}, "pass"),
            (403, {}, "pass"), (200, {"profile": "record"}, "fail"),
            (403, {"profile": "record"}, "fail"), (200, {"error": "unknown"}, "inconclusive"),
            (404, {"profile": "record"}, "fail"),
            (200, {"profile": None}, "inconclusive"), (404, {}, "inconclusive"),
            (500, {}, "inconclusive"),
        ):
            with self.subTest(status=status, body=body):
                self.assert_status(check_web005(self.config, response(status, body=body)), expected)

    def test_web005_recognizes_configured_login_redirect(self):
        res = response(html=True)
        redirected = HttpResponse(res._response, redirected_to_login=True)
        self.assert_status(check_web005(self.config, redirected), "pass")
        self.assert_status(check_web005(self.config, res), "inconclusive")

    def test_web006_admin_baseline_and_analyst_comparison(self):
        baseline = response(body={"admin_record": "record"})
        for admin_res, analyst_res, expected in (
            (baseline, response(body={"admin_record": "record"}), "fail"),
            (baseline, response(403, body={"error": "access_denied"}), "pass"),
            (baseline, response(403, body={"admin_record": "record"}), "fail"),
            (baseline, response(404, body={"admin_record": "record"}), "fail"),
            (baseline, response(body={"admin_record": "different"}), "inconclusive"),
            (baseline, response(body={"error": "unknown"}), "inconclusive"),
            (baseline, response(404), "inconclusive"),
            (response(403), response(403), "inconclusive"),
            (response(body={"admin_record": None}), response(403), "inconclusive"),
            (None, response(403), "inconclusive"), (baseline, None, "inconclusive"),
        ):
            with self.subTest(expected=expected):
                self.assert_status(check_web006(self.config, self.admin, self.analyst, admin_res, analyst_res), expected)

    def test_web006_role_verification_is_mandatory(self):
        baseline = response(body={"admin_record": "record"})
        self.assert_status(check_web006(self.config, self.analyst, self.admin, baseline, response(403)), "inconclusive")

    def test_web007_cache_directive_not_substring(self):
        cases = (("no-store", "pass"), ("private, NO-STORE", "pass"), ("public, max-age=60", "fail"),
                 ("no-cache", "fail"), ("private", "fail"), ("x-no-store", "fail"),
                 ('extension="value,no-store"', "fail"), ("no-store=1", "fail"), (None, "fail"))
        for value, expected in cases:
            with self.subTest(value=value):
                headers = {} if value is None else {"Cache-Control": value}
                finding = check_web007(self.config, self.analyst, response(headers=headers, body={"profile": "record"}))
                self.assert_status(finding, expected)

    def test_web007_inconclusive_without_verified_sensitive_response(self):
        for auth, res in ((None, response(body={"profile": "record"})), (self.analyst, response(401)),
                          (self.analyst, response(body={"error": "unknown"})), (self.analyst, response(404)),
                          (self.analyst, None)):
            self.assert_status(check_web007(self.config, auth, res), "inconclusive")

    def test_web008_field_presence_and_500_alone(self):
        for body, expected in (({"debug_trace": "trace"}, "fail"), ({"debug_trace": None}, "fail"),
                               ({"error": "internal_error"}, "pass"), ({"error": "internal_error", "debug_trace": ""}, "fail"),
                               ({}, "inconclusive"), (["debug_trace"], "inconclusive"), (None, "inconclusive")):
            with self.subTest(body=body):
                self.assert_status(check_web008(self.config, response(500, body=body)), expected)
        self.assert_status(check_web008(self.config, response(500, invalid_json=True)), "inconclusive")
        self.assert_status(check_web008(self.config, response(404, body={"error": "not_found"})), "inconclusive")
        self.assert_status(check_web008(self.config, response(404, body={"debug_trace": "trace"})), "fail")

    def test_changed_paths_and_record_markers(self):
        config = ScanConfig(self.config.origin, resources=ResourcePaths(catalog="/products", profile="/account", admin="/restricted", diagnostics="/error"),
                            login=LoginSettings(login_path="/signin"), profile_field="account", admin_record_field="record")
        findings = (
            check_web001(config, response(headers={"X-Frame-Options": "DENY"}, html=True)),
            check_web002(config, response(headers={"X-Content-Type-Options": "nosniff"}, html=True)),
            check_web003(config, verified(cookies=(CookieAttributes(True, "strict"),))),
            check_web004(config, verified(cookies=(CookieAttributes(True, "strict"),))),
            check_web005(config, response(401)),
            check_web006(config, self.admin, self.analyst, response(body={"record": 123}), response(403)),
            check_web007(config, self.analyst, response(headers={"Cache-Control": "no-store"}, body={"account": "data"})),
            check_web008(config, response(500, body={"error": "internal_error"})),
        )
        self.assertEqual([f.check_id for f in findings], [f"WEB-{i:03d}" for i in range(1, 9)])
        self.assertEqual([f.resource for f in findings], ["/products", "/products", "/signin", "/signin", "/account", "/restricted", "/account", "/error"])
        self.assertTrue(all(f.status is CheckStatus.PASS for f in findings))

    def test_evidence_does_not_copy_sensitive_response_values(self):
        secret = "synthetic-secret-token"
        findings = (
            check_web001(self.config, response(headers={"Content-Security-Policy": f"frame-ancestors https://{secret}.invalid"}, html=True)),
            check_web002(self.config, response(headers={"X-Content-Type-Options": secret}, html=True)),
            check_web005(self.config, response(body={"profile": secret})),
            check_web006(self.config, self.admin, self.analyst, response(body={"admin_record": secret}), response(body={"admin_record": secret})),
            check_web007(self.config, self.analyst, response(headers={"Cache-Control": secret}, body={"profile": secret})),
            check_web008(self.config, response(500, body={"debug_trace": secret})),
        )
        self.assertNotIn(secret, json.dumps([finding.to_dict() for finding in findings]))

    def test_transport_error_can_be_represented_without_fabricating_a_finding(self):
        finding = result(self.config, "WEB-002", CheckStatus.ERROR, "Request timed out")
        self.assert_status(finding, "error")
        self.assertEqual(finding.evidence, "")
        self.assertEqual(finding.remediation, "")
