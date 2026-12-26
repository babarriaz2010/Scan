"""Synchronous scan orchestration, independent of Flask and storage."""

from collections.abc import Callable
from uuid import uuid4

from .auth import AuthResult, AuthState, authenticate
from .checks import (
    check_web001, check_web002, check_web003, check_web004,
    check_web005, check_web006, check_web007, check_web008,
)
from .checks.common import is_success, json_object, record_present, result
from .config import ScanConfig, ScanMode
from .http_client import HttpClient, HttpClientError, OriginViolation
from .models import AuthContext, CheckResult, CheckStatus, ScanResult, ScanStatus


PUBLIC_CHECK_IDS = ("WEB-001", "WEB-002", "WEB-005", "WEB-008")
FULL_CHECK_IDS = tuple(f"WEB-{i:03d}" for i in range(1, 9))
CONCLUSIVE = {CheckStatus.PASS, CheckStatus.FAIL, CheckStatus.NOT_APPLICABLE}


def requested_check_ids(mode: ScanMode) -> tuple[str, ...]:
    return PUBLIC_CHECK_IDS if ScanMode(mode) is ScanMode.PUBLIC else FULL_CHECK_IDS


def final_scan_status(findings: tuple[CheckResult, ...]) -> ScanStatus:
    """Security failures count as assessed checks, not execution failures."""
    assessed = sum(f.status in CONCLUSIVE for f in findings)
    if findings and assessed == len(findings):
        return ScanStatus.COMPLETED
    if assessed:
        return ScanStatus.PARTIAL
    return ScanStatus.FAILED


def _safe_error(exc: Exception) -> str:
    """Never copy arbitrary exception messages, URLs or request bodies."""
    if isinstance(exc, OriginViolation):
        return "Request or redirect blocked by authorized-origin validation."
    if isinstance(exc, HttpClientError):
        if str(exc) == "Request timed out":
            return "Request timed out."
        if str(exc) == "Redirect limit exceeded":
            return "Redirect limit exceeded."
        return "HTTP request failed."
    return "An unexpected technical failure prevented this check from completing."


def _authenticate(config: ScanConfig, role: AuthContext) -> AuthResult:
    try:
        return authenticate(config, role)
    except Exception:
        return AuthResult(role, AuthState.ERROR, "Authentication encountered a technical failure.")


def _close(client) -> None:
    if client is not None:
        try:
            client.close()
        except Exception:
            # A cleanup error must not discard established evidence.
            pass


def run_scan(config: ScanConfig, scan_id: str | None = None,
             on_result: Callable[[CheckResult], None] | None = None) -> ScanResult:
    """Produce exactly one result per requested check, even on a request failure."""
    scan_id = scan_id or str(uuid4())
    requested = requested_check_ids(config.mode)
    findings: dict[str, CheckResult] = {}

    def emit(finding: CheckResult) -> None:
        findings[finding.check_id] = finding
        if on_result is not None:
            on_result(finding)

    def error(check_id: str, exc: Exception) -> None:
        emit(result(config, check_id, CheckStatus.ERROR, _safe_error(exc)))

    def evaluate(check_id: str, operation: Callable[[], CheckResult]) -> None:
        try:
            finding = operation()
            if finding.check_id != check_id:
                raise ValueError("Unexpected check ID")
        except Exception as exc:
            error(check_id, exc)
        else:
            emit(finding)

    # Public checks run first and never consume an authenticated client.
    public = None
    try:
        public = HttpClient(config)
        try:
            catalog = public.get(config.resources.catalog)
        except Exception as exc:
            for check_id in ("WEB-001", "WEB-002"):
                error(check_id, exc)
        else:
            evaluate("WEB-001", lambda: check_web001(config, catalog))
            evaluate("WEB-002", lambda: check_web002(config, catalog))
        evaluate("WEB-005", lambda: check_web005(config, public.get(config.resources.profile)))
        evaluate("WEB-008", lambda: check_web008(config, public.get(config.resources.diagnostics)))
    except Exception as exc:
        for check_id in PUBLIC_CHECK_IDS:
            if check_id not in findings:
                error(check_id, exc)
    finally:
        _close(public)

    if config.mode is ScanMode.FULL:
        analyst = admin = None
        try:
            analyst = _authenticate(config, AuthContext.ANALYST)
            evaluate("WEB-003", lambda: check_web003(config, analyst))
            evaluate("WEB-004", lambda: check_web004(config, analyst))
            admin = _authenticate(config, AuthContext.ADMIN)

            def role_check() -> CheckResult:
                if not (admin.verified and analyst.verified and admin.client is not None and analyst.client is not None):
                    return check_web006(config, admin, analyst, None, None)
                baseline = admin.client.get(config.resources.admin)
                # Do not request analyst access until admin baseline is established.
                if not is_success(baseline) or not record_present(json_object(baseline), config.admin_record_field):
                    return check_web006(config, admin, analyst, baseline, None)
                comparison = analyst.client.get(config.resources.admin)
                return check_web006(config, admin, analyst, baseline, comparison)

            def caching_check() -> CheckResult:
                profile = analyst.client.get(config.resources.profile) if analyst.verified and analyst.client is not None else None
                return check_web007(config, analyst, profile)

            evaluate("WEB-006", role_check)
            evaluate("WEB-007", caching_check)
        except Exception as exc:
            for check_id in FULL_CHECK_IDS:
                if check_id not in findings:
                    error(check_id, exc)
        finally:
            _close(analyst)
            _close(admin)

    # Final reports always follow the specification's check ID order.
    ordered = tuple(findings[check_id] for check_id in requested)
    return ScanResult(scan_id, final_scan_status(ordered), ordered, len(requested))
