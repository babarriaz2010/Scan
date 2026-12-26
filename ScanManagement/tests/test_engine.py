import unittest
from unittest.mock import Mock, patch

from scanner.auth import AuthResult, AuthState
from scanner.config import Credentials, ScanConfig
from scanner.engine import run_scan
from scanner.http_client import CookieAttributes, HttpClientError, OriginViolation
from scanner.models import AuthContext, ScanStatus
from tests.test_checks import response


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.config = ScanConfig("http://127.0.0.1:8081")
        self.full = ScanConfig(self.config.origin, mode="full",
                               analyst=Credentials("test-analyst", "test-password"),
                               admin=Credentials("test-admin", "test-password"))
        self.catalog = response(headers={"Content-Security-Policy": "frame-ancestors 'none'",
                                         "X-Content-Type-Options": "nosniff"}, html=True)

    def public_response(self, path):
        return {"/catalog": self.catalog, "/private/profile": response(401),
                "/diagnostics": response(500, body={"error": "internal_error"})}[path]

    def roles(self, mixed=False, admin_allowed=True):
        calls = []
        admin = Mock()
        analyst = Mock()

        def admin_get(path):
            calls.append(("admin", path))
            return response(body={"admin_record": "restricted"}) if admin_allowed else response(403)

        def analyst_get(path):
            calls.append(("analyst", path))
            if path == "/admin":
                return response(body={"admin_record": "restricted"}) if mixed else response(403)
            return response(headers={"Cache-Control": "public" if mixed else "no-store"}, body={"profile": "synthetic"})

        admin.get.side_effect = admin_get
        analyst.get.side_effect = analyst_get
        return (AuthResult(AuthContext.ANALYST, AuthState.VERIFIED, "Verified", analyst,
                           (CookieAttributes(not mixed, "lax"),)),
                AuthResult(AuthContext.ADMIN, AuthState.VERIFIED, "Verified", admin), calls)

    def test_public_mode_never_authenticates_and_fetches_catalog_once(self):
        seen = []
        with patch("scanner.engine.HttpClient") as factory, patch("scanner.engine.authenticate") as auth:
            public = factory.return_value
            public.get.side_effect = self.public_response
            scan = run_scan(self.config, "public-scan", seen.append)
        auth.assert_not_called()
        factory.assert_called_once_with(self.config)
        self.assertEqual([call.args[0] for call in public.get.call_args_list], ["/catalog", "/private/profile", "/diagnostics"])
        public.close.assert_called_once()
        self.assertEqual(scan.status, ScanStatus.COMPLETED)
        self.assertEqual(scan.total_checks, 4)
        self.assertEqual([x.check_id for x in scan.results], ["WEB-001", "WEB-002", "WEB-005", "WEB-008"])
        self.assertEqual(list(scan.results), seen)

    def test_full_mixed_and_secure_modes_with_ordered_results(self):
        for mixed in (False, True):
            analyst, admin, calls = self.roles(mixed)
            seen = []
            def public_response(path):
                if mixed and path == "/diagnostics":
                    return response(500, body={"debug_trace": "internal"})
                return self.public_response(path)
            with self.subTest(mixed=mixed), patch("scanner.engine.HttpClient") as factory, patch("scanner.engine.authenticate", side_effect=[analyst, admin]) as auth:
                public = factory.return_value
                public.get.side_effect = public_response
                scan = run_scan(self.full, on_result=seen.append)
                self.assertEqual(scan.status, ScanStatus.COMPLETED)
                self.assertEqual(scan.total_checks, 8)
                self.assertEqual([f.check_id for f in scan.results], [f"WEB-{i:03d}" for i in range(1, 9)])
                self.assertEqual({f.check_id for f in scan.results if f.status.value == "fail"}, {"WEB-003", "WEB-006", "WEB-007", "WEB-008"} if mixed else set())
                self.assertEqual(len(seen), 8)
                self.assertEqual([call.args[1] for call in auth.call_args_list], [AuthContext.ANALYST, AuthContext.ADMIN])
                self.assertEqual(calls, [("admin", "/admin"), ("analyst", "/admin"), ("analyst", "/private/profile")])
                analyst.client.close.assert_called_once()
                admin.client.close.assert_called_once()
                public.close.assert_called_once()

    def test_missing_resource_results_in_partial_scan(self):
        with patch("scanner.engine.HttpClient") as factory:
            factory.return_value.get.side_effect = lambda path: response(404) if path == "/catalog" else self.public_response(path)
            scan = run_scan(self.config)
        self.assertEqual(scan.status, ScanStatus.PARTIAL)
        self.assertEqual([f.status.value for f in scan.results], ["inconclusive", "inconclusive", "pass", "pass"])

    def test_request_failure_preserves_prior_and_later_findings(self):
        with patch("scanner.engine.HttpClient") as factory:
            def fetch(path):
                if path == "/private/profile":
                    raise HttpClientError("Request timed out")
                return self.public_response(path)
            factory.return_value.get.side_effect = fetch
            scan = run_scan(self.config)
        self.assertEqual(scan.status, ScanStatus.PARTIAL)
        self.assertEqual([f.status.value for f in scan.results], ["pass", "pass", "error", "pass"])
        self.assertEqual(scan.results[2].explanation, "Request timed out.")

    def test_catalog_failure_yields_two_errors_without_retry(self):
        with patch("scanner.engine.HttpClient") as factory:
            factory.return_value.get.side_effect = [OriginViolation("secret-value"), response(401), response(500, body={"error":"generic"})]
            scan = run_scan(self.config)
        self.assertEqual([f.status.value for f in scan.results], ["error", "error", "pass", "pass"])
        self.assertNotIn("secret-value", str(scan.to_dict()))
        self.assertEqual(factory.return_value.get.call_count, 3)

    def test_all_request_failures_result_in_failed_scan(self):
        with patch("scanner.engine.HttpClient") as factory:
            factory.return_value.get.side_effect = HttpClientError("untrusted error containing secret")
            scan = run_scan(self.config)
        self.assertEqual(scan.status, ScanStatus.FAILED)
        self.assertEqual(len(scan.results), 4)
        self.assertTrue(all(f.status.value == "error" for f in scan.results))
        self.assertNotIn("secret", str(scan.to_dict()))

    def test_failed_login_preserves_public_results(self):
        missing = [AuthResult(role, AuthState.INCONCLUSIVE, "Failed login") for role in (AuthContext.ANALYST, AuthContext.ADMIN)]
        with patch("scanner.engine.HttpClient") as factory, patch("scanner.engine.authenticate", side_effect=missing):
            factory.return_value.get.side_effect = self.public_response
            scan = run_scan(self.full)
        self.assertEqual(scan.status, ScanStatus.PARTIAL)
        self.assertEqual([f.status.value for f in scan.results], ["pass", "pass", "inconclusive", "inconclusive", "pass", "inconclusive", "inconclusive", "pass"])

    def test_failed_admin_baseline_skips_analyst_admin_request(self):
        analyst, admin, calls = self.roles(admin_allowed=False)
        with patch("scanner.engine.HttpClient") as factory, patch("scanner.engine.authenticate", side_effect=[analyst, admin]):
            factory.return_value.get.side_effect = self.public_response
            scan = run_scan(self.full)
        self.assertEqual(calls, [("admin", "/admin"), ("analyst", "/private/profile")])
        self.assertEqual(scan.results[5].status.value, "inconclusive")
        self.assertEqual(scan.results[6].status.value, "pass")
        self.assertEqual(scan.status, ScanStatus.PARTIAL)

    def test_role_request_timeout_does_not_prevent_caching_check(self):
        analyst, admin, _ = self.roles()
        admin.client.get.side_effect = HttpClientError("Request timed out")
        with patch("scanner.engine.HttpClient") as factory, patch("scanner.engine.authenticate", side_effect=[analyst, admin]):
            factory.return_value.get.side_effect = self.public_response
            scan = run_scan(self.full)
        self.assertEqual(scan.results[5].status.value, "error")
        self.assertEqual(scan.results[6].status.value, "pass")
        self.assertEqual(scan.status, ScanStatus.PARTIAL)
