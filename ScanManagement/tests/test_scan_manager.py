import threading
import time
import unittest
from uuid import UUID

from scanner.checks.common import result
from scanner.config import Credentials, ScanConfig
from scanner.engine import requested_check_ids
from scanner.models import CheckStatus, ScanResult, ScanStatus
from scanner.scan_manager import ScanCapacityError, ScanManager


def wait_final(manager, scan_id, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        snapshot = manager.get(scan_id)
        if snapshot.status in {ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED}:
            return snapshot
        time.sleep(0.01)
    raise AssertionError("Scan did not finish within the test deadline")


def passing_runner(config, scan_id, publish):
    findings = tuple(result(config, check_id, CheckStatus.PASS, "Test result") for check_id in requested_check_ids(config.mode))
    for finding in findings:
        publish(finding)
    return ScanResult(scan_id, ScanStatus.COMPLETED, findings, len(findings))


class ScanManagerTests(unittest.TestCase):
    def setUp(self):
        self.config = ScanConfig("http://127.0.0.1:8081")

    def test_unique_ids_and_independent_snapshots(self):
        with ScanManager(runner=passing_runner) as manager:
            a = manager.start(self.config)
            b = manager.start(ScanConfig(self.config.origin, mode="full"))
            self.assertNotEqual(UUID(a), UUID(b))
            first, second = wait_final(manager, a), wait_final(manager, b)
            self.assertEqual(first.total_checks, 4)
            self.assertEqual(second.total_checks, 8)
            self.assertEqual(len(first.results), 4)
            self.assertEqual(len(second.results), 8)
            self.assertIsNone(manager.get("missing-id"))

    def test_progress_and_capacity_while_running(self):
        started, release = threading.Event(), threading.Event()

        def runner(config, scan_id, publish):
            publish(result(config, "WEB-001", CheckStatus.PASS, "First result"))
            started.set()
            if not release.wait(3):
                raise RuntimeError("Test synchronization timeout")
            # Returning a subset deliberately exercises manager reconciliation.
            return ScanResult(scan_id, ScanStatus.PARTIAL, ())

        with ScanManager(max_workers=1, max_active=2, runner=runner) as manager:
            try:
                a = manager.start(self.config)
                self.assertTrue(started.wait(2))
                running = manager.get(a)
                self.assertEqual(running.status, ScanStatus.RUNNING)
                self.assertEqual(len(running.results), 1)
                b = manager.start(self.config)
                self.assertEqual(manager.get(b).status, ScanStatus.QUEUED)
                with self.assertRaises(ScanCapacityError):
                    manager.start(self.config)
            finally:
                release.set()
            self.assertEqual(wait_final(manager, a).status, ScanStatus.PARTIAL)
            self.assertEqual(wait_final(manager, b).status, ScanStatus.PARTIAL)
            self.assertEqual(len(running.results), 1)  # old snapshot remains immutable

    def test_worker_exception_keeps_progress_and_fills_missing_checks(self):
        def runner(config, scan_id, publish):
            publish(result(config, "WEB-001", CheckStatus.PASS, "Established result"))
            raise RuntimeError("secret-password-or-token")

        with ScanManager(runner=runner) as manager:
            config = ScanConfig(self.config.origin, analyst=Credentials("test-user", "secret-password-or-token"))
            scan_id = manager.start(config)
            snapshot = wait_final(manager, scan_id)
        self.assertEqual(snapshot.status, ScanStatus.PARTIAL)
        self.assertEqual([f.status.value for f in snapshot.results], ["pass", "error", "error", "error"])
        self.assertNotIn("secret-password-or-token", str(snapshot.to_dict()))

    def test_worker_exception_before_any_result_is_failed(self):
        def runner(*args):
            raise RuntimeError("Unexpected failure")

        with ScanManager(runner=runner) as manager:
            snapshot = wait_final(manager, manager.start(self.config))
        self.assertEqual(snapshot.status, ScanStatus.FAILED)
        self.assertEqual(len(snapshot.results), 4)
        self.assertTrue(all(f.status is CheckStatus.ERROR for f in snapshot.results))

    def test_closed_manager_rejects_new_work(self):
        manager = ScanManager(runner=passing_runner)
        manager.shutdown()
        with self.assertRaises(ScanCapacityError):
            manager.start(self.config)
