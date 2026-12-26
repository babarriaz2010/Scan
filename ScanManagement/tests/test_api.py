import re
import csv
import io
import unittest
from unittest.mock import Mock

from app import create_app
from scanner.config import ScanMode
from scanner.models import AuthContext, CheckResult, CheckStatus, ScanResult, ScanStatus
from scanner.scan_manager import ScanCapacityError


class FlaskRouteTests(unittest.TestCase):
    def setUp(self):
        self.manager = Mock()
        self.manager.start.return_value = "test-scan-id"
        self.finding = CheckResult("WEB-002", "MIME sniffing protection", "/catalog", AuthContext.PUBLIC,
                                   CheckStatus.PASS, "Required header present", "nosniff")
        self.manager.get.return_value = ScanResult("test-scan-id", ScanStatus.COMPLETED, (self.finding,), 4)
        self.app = create_app(self.manager)
        self.app.config.update(TESTING=True)
        self.client = self.app.test_client()

    def form_data(self, **changes):
        page = self.client.get("/")
        match = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))
        self.assertIsNotNone(match)
        data = {"csrf_token": match.group(1), "authorized": "yes", "origin": "http://127.0.0.1:8081", "mode": "public"}
        data.update(changes)
        return data

    def test_form_and_local_security_headers(self):
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        body = page.get_data(as_text=True)
        for field in ("catalog", "profile", "admin", "diagnostics", "login_path", "verification_path", "role_field", "session_cookie", "analyst_password", "admin_password"):
            self.assertIn(f'name="{field}"', body)
        self.assertIn('type="password"', body)
        self.assertEqual(page.headers["Cache-Control"], "no-store")
        self.assertEqual(page.headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", page.headers["Content-Security-Policy"])

    def test_public_scan_form_ignores_optional_credentials(self):
        data = self.form_data(analyst_username="test-user", analyst_password="test-password")
        page = self.client.post("/scans", data=data)
        self.assertEqual(page.status_code, 303)
        self.assertTrue(page.headers["Location"].endswith("/scans/test-scan-id"))
        config = self.manager.start.call_args.args[0]
        self.assertEqual(config.mode, ScanMode.PUBLIC)
        self.assertIsNone(config.analyst)
        self.assertIsNone(config.admin)

    def test_full_configuration_passes_all_custom_fields(self):
        form = self.form_data(mode="full", origin="http://127.0.0.1:8082", catalog="/products", profile="/account",
                              admin="/restricted", diagnostics="/error", login_path="/signin", verification_path="/identity",
                              username_field="email", password_field="secret", authenticated_field="ok", role_field="group",
                              session_cookie="session", analyst_role="reader", admin_role="owner", profile_field="account",
                              admin_record_field="record", timeout="3", analyst_username="reader", analyst_password="synthetic-test-password",
                              admin_username="owner", admin_password="other-test-password")
        page = self.client.post("/scans", data=form)
        self.assertEqual(page.status_code, 303)
        config = self.manager.start.call_args.args[0]
        self.assertEqual(config.mode, ScanMode.FULL)
        self.assertEqual(config.resources.catalog, "/products")
        self.assertEqual(config.login.username_field, "email")
        self.assertEqual(config.login.admin_role, "owner")
        self.assertEqual(config.login.verification_path, "/identity")
        self.assertEqual(config.profile_field, "account")
        self.assertEqual(config.admin_record_field, "record")
        self.assertEqual(config.timeout, 3)
        self.assertEqual(config.analyst.password, "synthetic-test-password")
        self.assertEqual(config.admin.password, "other-test-password")
        self.assertNotIn("synthetic-test-password", page.get_data(as_text=True))
        with self.client.session_transaction() as session:
            self.assertEqual(set(session.keys()), {"csrf_token"})

    def test_invalid_origin_and_paths_never_start_scan(self):
        for changes in ({"origin": "http://example.invalid"}, {"catalog": "//example.invalid"}, {"timeout": "NaN"}, {"mode": "unknown"}, {"login_path": "https://example.invalid/login"}):
            with self.subTest(changes=changes):
                page = self.client.post("/scans", data=self.form_data(**changes))
                self.assertEqual(page.status_code, 400)
                self.assertIn("Invalid configuration", page.get_data(as_text=True))
        self.manager.start.assert_not_called()

    def test_no_credential_echo_on_invalid_submission(self):
        password = "synthetic-secret-not-for-reports"
        page = self.client.post("/scans", data=self.form_data(mode="full", origin="invalid", analyst_password=password))
        self.assertEqual(page.status_code, 400)
        self.assertNotIn(password, page.get_data(as_text=True))

    def test_csrf_and_authorization_required(self):
        page = self.client.post("/scans", data={"origin": "http://127.0.0.1:8081", "authorized": "yes"})
        self.assertEqual(page.status_code, 403)
        page = self.client.post("/scans", data=self.form_data(authorized="no"))
        self.assertEqual(page.status_code, 400)
        page = self.client.post("/scans", data=self.form_data(csrf_token="bad-token"))
        self.assertEqual(page.status_code, 403)
        self.manager.start.assert_not_called()

    def test_capacity_error_is_safe(self):
        self.manager.start.side_effect = ScanCapacityError("synthetic-secret")
        page = self.client.post("/scans", data=self.form_data())
        self.assertEqual(page.status_code, 503)
        self.assertNotIn("synthetic-secret", page.get_data(as_text=True))

    def test_json_api_returns_shared_contract(self):
        response = self.client.get("/api/scans/test-scan-id")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json, self.manager.get.return_value.to_dict())
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_results_view_and_running_refresh(self):
        page = self.client.get("/scans/test-scan-id")
        self.assertEqual(page.status_code, 200)
        self.assertIn("WEB-002", page.get_data(as_text=True))
        self.assertNotIn('http-equiv="refresh"', page.get_data(as_text=True))
        self.manager.get.return_value = ScanResult("test-scan-id", ScanStatus.RUNNING, (), 8)
        page = self.client.get("/scans/test-scan-id")
        self.assertIn('http-equiv="refresh" content="2"', page.get_data(as_text=True))
        self.assertIn("0 of 8 checks evaluated", page.get_data(as_text=True))

    def test_results_html_escapes_untrusted_evidence(self):
        finding = CheckResult("WEB-002", "Unsafe <script>", "/catalog", AuthContext.PUBLIC,
                              CheckStatus.PASS, "<img src=x onerror=alert(1)>", "<script>alert(1)</script>")
        self.manager.get.return_value = ScanResult("test-scan-id", ScanStatus.COMPLETED, (finding,), 1)
        html = self.client.get("/scans/test-scan-id").get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<img src=x", html)

    def test_unknown_scan_and_nonlocal_request(self):
        self.manager.get.return_value = None
        self.assertEqual(self.client.get("/scans/missing").status_code, 404)
        api = self.client.get("/api/scans/missing")
        self.assertEqual(api.status_code, 404)
        self.assertEqual(api.json, {"error": "scan_not_found"})
        self.assertEqual(self.client.get("/", environ_overrides={"REMOTE_ADDR": "192.0.2.1"}).status_code, 403)
        self.assertEqual(self.client.get("/", headers={"Host": "example.invalid"}).status_code, 400)

    def test_final_report_downloads_match_api_data(self):
        api = self.client.get("/api/scans/test-scan-id").json
        html = self.client.get("/scans/test-scan-id/report/html")
        csv_response = self.client.get("/scans/test-scan-id/report/csv")
        for response, extension, mimetype in ((html, "html", "text/html"), (csv_response, "csv", "text/csv")):
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.mimetype, mimetype)
            self.assertIn("attachment", response.headers["Content-Disposition"])
            self.assertIn(f"assessment-test-scan-id.{extension}", response.headers["Content-Disposition"])
            self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("nosniff", html.get_data(as_text=True))
        self.assertIn("default-src 'none'", html.headers["Content-Security-Policy"])
        rows = list(csv.DictReader(io.StringIO(csv_response.data.decode("utf-8-sig"))))
        self.assertEqual(len(rows), len(api["results"]))
        self.assertEqual(rows[0]["check_id"], api["results"][0]["check_id"])
        self.assertEqual(rows[0]["evidence"], api["results"][0]["evidence"])
        self.assertEqual(rows[0]["scan_status"], api["status"])

    def test_download_buttons_only_appear_when_final(self):
        final = self.client.get("/scans/test-scan-id").get_data(as_text=True)
        self.assertIn("Download HTML", final)
        self.assertIn("Download CSV", final)
        self.manager.get.return_value = ScanResult("test-scan-id", ScanStatus.RUNNING, (), 4)
        running = self.client.get("/scans/test-scan-id").get_data(as_text=True)
        self.assertNotIn("Download HTML", running)
        self.assertNotIn("Download CSV", running)
        for extension in ("html", "csv"):
            response = self.client.get(f"/scans/test-scan-id/report/{extension}")
            self.assertEqual(response.status_code, 409)
            self.assertEqual(response.json, {"error": "scan_not_final"})

    def test_report_missing_scan_or_unsupported_format_returns_404(self):
        self.assertEqual(self.client.get("/scans/test-scan-id/report/pdf").status_code, 404)
        self.manager.get.return_value = None
        for extension in ("html", "csv"):
            self.assertEqual(self.client.get(f"/scans/missing/report/{extension}").status_code, 404)
