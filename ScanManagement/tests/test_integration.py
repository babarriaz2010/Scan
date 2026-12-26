"""End-to-end tests against private instances of the supplied synthetic lab.

The lab processes bind disposable IPv4 loopback ports and are stopped after
the suite. Existing user-run lab instances and the original lab.py are untouched.
"""

import csv
import io
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from app import create_app
from scanner.config import ScanConfig
from scanner.engine import run_scan
from scanner.reporting import CSV_FIELDS, csv_safe_cell
from scanner.scan_manager import ScanManager


LAB_PATH = Path(__file__).resolve().parent.parent / "lab.py"
PUBLIC_IDS = ["WEB-001", "WEB-002", "WEB-005", "WEB-008"]
FULL_IDS = [f"WEB-{i:03d}" for i in range(1, 9)]


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


class LabIntegrationTests(unittest.TestCase):
    @classmethod
    def start_lab(cls, variant, source=LAB_PATH):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        process = subprocess.Popen(
            [sys.executable, str(source), "--variant", variant, "--port", str(port)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        cls.addClassCleanup(stop_process, process)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError("Supplied lab process exited during startup.")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    pass
                if process.poll() is None:
                    return f"http://127.0.0.1:{port}", process
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("Supplied lab did not become ready.")

    @classmethod
    def setUpClass(cls):
        cls.mixed, _ = cls.start_lab("mixed")
        cls.secure, _ = cls.start_lab("secure")

    def setUp(self):
        self.manager = ScanManager()
        self.addCleanup(self.manager.shutdown)
        self.client = create_app(self.manager).test_client()

    def submit(self, origin, mode="public", **overrides):
        page = self.client.get("/")
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))
        self.assertIsNotNone(token)
        form = dict(origin=origin, mode=mode, authorized="yes", csrf_token=token.group(1))
        if mode == "full":
            # These are the supplied synthetic lab accounts only.
            form.update(analyst_username="analyst", analyst_password="analyst-lab",
                        admin_username="admin", admin_password="admin-lab")
        form.update(overrides)
        submitted = self.client.post("/scans", data=form)
        self.assertEqual(submitted.status_code, 303)
        return submitted.headers["Location"].rsplit("/", 1)[-1]

    def wait_for_scan(self, scan_id):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            response = self.client.get(f"/api/scans/{scan_id}")
            self.assertEqual(response.status_code, 200)
            data = response.json
            if data["status"] not in {"queued", "running"}:
                return data
            time.sleep(0.025)
        self.fail("Scan did not finish within the integration test deadline.")

    def assert_reports(self, data):
        base = f"/scans/{data['scan_id']}"
        page = self.client.get(base)
        html = self.client.get(base + "/report/html")
        csv_response = self.client.get(base + "/report/csv")
        self.assertEqual((page.status_code, html.status_code, csv_response.status_code), (200, 200, 200))
        rows = list(csv.DictReader(io.StringIO(csv_response.data.decode("utf-8-sig"))))
        self.assertEqual(len(rows), len(data["results"]))
        for row, finding in zip(rows, data["results"]):
            self.assertEqual(row["scan_id"], data["scan_id"])
            self.assertEqual(row["scan_status"], data["status"])
            self.assertEqual(row["total_checks"], str(data["total_checks"]))
            for field in CSV_FIELDS[3:]:
                self.assertEqual(row[field], csv_safe_cell(finding.get(field, "")))
            self.assertIn(finding["check_id"].encode(), html.data)
            self.assertIn(finding["check_id"].encode(), page.data)
        for secret in (b"analyst-lab", b"admin-lab", b"Synthetic restricted record", b"Synthetic diagnostic trace", b"Synthetic profile"):
            for payload in (page.data, html.data, csv_response.data, self.client.get(f"/api/scans/{data['scan_id']}").data):
                self.assertNotIn(secret, payload)

    def test_public_and_full_modes_both_variants(self):
        expected = (
            (self.mixed, "public", PUBLIC_IDS, ["pass", "pass", "pass", "fail"]),
            (self.secure, "public", PUBLIC_IDS, ["pass"] * 4),
            (self.mixed, "full", FULL_IDS, ["pass", "pass", "fail", "pass", "pass", "fail", "fail", "fail"]),
            (self.secure, "full", FULL_IDS, ["pass"] * 8),
        )
        for origin, mode, ids, statuses in expected:
            with self.subTest(mode=mode, origin=origin):
                data = self.wait_for_scan(self.submit(origin, mode))
                self.assertEqual(data["status"], "completed")
                self.assertEqual(data["total_checks"], len(ids))
                self.assertEqual([f["check_id"] for f in data["results"]], ids)
                self.assertEqual([f["status"] for f in data["results"]], statuses)
                self.assert_reports(data)

    def test_concurrent_scans_are_independent(self):
        a = self.submit(self.mixed, "full")
        b = self.submit(self.secure, "full")
        self.assertNotEqual(a, b)
        mixed, secure = self.wait_for_scan(a), self.wait_for_scan(b)
        self.assertEqual(mixed["status"], "completed")
        self.assertEqual(secure["status"], "completed")
        self.assertEqual(sum(f["status"] == "fail" for f in mixed["results"]), 4)
        self.assertEqual(sum(f["status"] == "fail" for f in secure["results"]), 0)

    def test_missing_resource_preserves_other_findings(self):
        data = self.wait_for_scan(self.submit(self.mixed, catalog="/__missing_catalog__"))
        self.assertEqual(data["status"], "partial")
        self.assertEqual([f["status"] for f in data["results"]], ["inconclusive", "inconclusive", "pass", "fail"])
        self.assert_reports(data)

    def test_single_invalid_login_preserves_public_findings(self):
        data = self.wait_for_scan(self.submit(self.secure, "full", analyst_password="intentionally-invalid-test-value"))
        self.assertEqual(data["status"], "partial")
        self.assertEqual([f["status"] for f in data["results"]], ["pass", "pass", "inconclusive", "inconclusive", "pass", "inconclusive", "inconclusive", "pass"])
        self.assertNotIn("intentionally-invalid-test-value", str(data))
        self.assert_reports(data)

    def test_unavailable_loopback_endpoint_reports_transport_errors(self):
        # Reserve a loopback port but do not listen: no third-party server is contacted.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
            scan = run_scan(ScanConfig(f"http://127.0.0.1:{port}", timeout=0.2))
        self.assertEqual(scan.status.value, "failed")
        self.assertEqual([f.status.value for f in scan.results], ["error"] * 4)

    def test_changed_paths_login_fields_and_markers(self):
        # Create a temporary, equivalent configuration of the supplied lab.
        # The original source is never edited or distributed.
        source = LAB_PATH.read_text(encoding="utf-8")
        for old, new in {
            '"/catalog"': '"/products"', '"/private/profile"': '"/account"',
            '"/admin"': '"/restricted"', '"/diagnostics"': '"/errors"',
            '"/login"': '"/signin"', '"/whoami"': '"/identity"',
            '"username"': '"email"', '"password"': '"secret"',
            '"authenticated"': '"ok"', '"role"': '"group"',
            'lab_session': 'assessment_session', '"profile"': '"account"',
            '"admin_record"': '"record"',
        }.items():
            source = source.replace(old, new)
        with tempfile.TemporaryDirectory(prefix="assessment-variant-") as directory:
            adapted = Path(directory) / "lab.py"
            adapted.write_text(source, encoding="utf-8")
            origin, process = self.start_lab("secure", adapted)
            try:
                data = self.wait_for_scan(self.submit(origin, "full", catalog="/products", profile="/account", admin="/restricted",
                                                   diagnostics="/errors", login_path="/signin", verification_path="/identity",
                                                   username_field="email", password_field="secret", authenticated_field="ok",
                                                   role_field="group", session_cookie="assessment_session", profile_field="account",
                                                   admin_record_field="record"))
            finally:
                stop_process(process)
        self.assertEqual(data["status"], "completed")
        self.assertEqual([f["status"] for f in data["results"]], ["pass"] * 8)
        self.assertEqual([f["resource"] for f in data["results"]], ["/products", "/products", "/signin", "/signin", "/account", "/restricted", "/account", "/errors"])
        self.assert_reports(data)
