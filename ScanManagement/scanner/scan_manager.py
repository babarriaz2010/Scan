"""Thread-safe, bounded background execution with in-memory result snapshots."""

from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from uuid import uuid4

from .checks.common import result
from .config import ScanConfig
from .engine import final_scan_status, requested_check_ids, run_scan
from .models import CheckResult, CheckStatus, ScanResult, ScanStatus


class ScanCapacityError(RuntimeError):
    """The manager cannot accept another active scan."""


class ScanManager:
    def __init__(self, *, max_workers: int = 2, max_active: int = 8, runner=run_scan):
        if max_workers < 1 or max_active < max_workers:
            raise ValueError("Active scan capacity must be at least the worker count")
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="assessment")
        self._max_active = max_active
        self._runner = runner
        self._lock = Lock()
        self._scans: dict[str, ScanResult] = {}
        self._closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.shutdown()

    def start(self, config: ScanConfig) -> str:
        requested = requested_check_ids(config.mode)
        with self._lock:
            if self._closed:
                raise ScanCapacityError("The scan manager is shut down.")
            active = sum(s.status in {ScanStatus.QUEUED, ScanStatus.RUNNING} for s in self._scans.values())
            if active >= self._max_active:
                raise ScanCapacityError("Scan capacity reached. Try again after a scan finishes.")
            scan_id = str(uuid4())
            self._scans[scan_id] = ScanResult(scan_id, ScanStatus.QUEUED, total_checks=len(requested))
            try:
                # Configuration (including credentials) is transient worker input;
                # it is never placed in the stored result snapshots.
                self._executor.submit(self._execute, scan_id, config)
            except RuntimeError:
                del self._scans[scan_id]
                raise ScanCapacityError("Unable to schedule the scan.") from None
        return scan_id

    def get(self, scan_id: str) -> ScanResult | None:
        with self._lock:
            return self._scans.get(scan_id)

    def _execute(self, scan_id: str, config: ScanConfig) -> None:
        requested = requested_check_ids(config.mode)
        total = len(requested)
        completed: dict[str, CheckResult] = {}
        with self._lock:
            self._scans[scan_id] = ScanResult(scan_id, ScanStatus.RUNNING, total_checks=total)

        def publish(finding: CheckResult) -> None:
            if finding.check_id not in requested or finding.check_id in completed:
                raise ValueError("Unexpected or duplicate check result")
            completed[finding.check_id] = finding
            ordered = tuple(completed[check_id] for check_id in requested if check_id in completed)
            with self._lock:
                self._scans[scan_id] = ScanResult(scan_id, ScanStatus.RUNNING, ordered, total)

        try:
            returned = self._runner(config, scan_id, publish)
            # Reconcile with the final engine response. Preserve previously
            # published evidence, and never leave an omitted check unreported.
            if returned.scan_id != scan_id:
                raise ValueError("Unexpected scan ID")
            for finding in returned.results:
                if finding.check_id not in requested:
                    raise ValueError("Unexpected check ID")
                completed.setdefault(finding.check_id, finding)
        except Exception:
            # No raw exception text: it may contain confidential request data.
            pass
        finally:
            for check_id in requested:
                if check_id not in completed:
                    completed[check_id] = result(config, check_id, CheckStatus.ERROR,
                                                 "The scan ended before this check could be evaluated.")
            ordered = tuple(completed[check_id] for check_id in requested)
            snapshot = ScanResult(scan_id, final_scan_status(ordered), ordered, total)
            with self._lock:
                self._scans[scan_id] = snapshot

    def shutdown(self, wait: bool = True) -> None:
        with self._lock:
            self._closed = True
        self._executor.shutdown(wait=wait)
