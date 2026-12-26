"""Shared check metadata and conservative response classification."""

from dataclasses import dataclass

from ..auth import AuthResult
from ..config import ScanConfig
from ..http_client import HttpResponse
from ..models import AuthContext, CheckResult, CheckStatus


@dataclass(frozen=True)
class CheckSpec:
    title: str
    resource: str
    context: AuthContext
    severity: str
    rationale: str
    remediation: str


PUBLIC, ANALYST = AuthContext.PUBLIC, AuthContext.ANALYST
SPECS = {
    "WEB-001": CheckSpec("Framing protection", "catalog", PUBLIC, "medium",
                         "Unrestricted framing may enable clickjacking.",
                         "Enforce a restrictive CSP frame-ancestors policy or appropriate X-Frame-Options."),
    "WEB-002": CheckSpec("MIME sniffing protection", "catalog", PUBLIC, "low",
                         "MIME sniffing can undermine the declared content type in supporting browsers.",
                         "Set X-Content-Type-Options: nosniff."),
    "WEB-003": CheckSpec("Session cookie HttpOnly", "login", ANALYST, "medium",
                         "JavaScript may read a session cookie without HttpOnly if script execution is compromised.",
                         "Add HttpOnly to the configured session cookie."),
    "WEB-004": CheckSpec("Session cookie SameSite", "login", ANALYST, "medium",
                         "An insufficient SameSite policy may increase cross-site request risks.",
                         "Explicitly set SameSite=Lax or SameSite=Strict and use appropriate CSRF defenses."),
    "WEB-005": CheckSpec("Authentication enforcement", "profile", PUBLIC, "high",
                         "Unauthenticated clients can retrieve protected profile data.",
                         "Enforce authentication server-side before returning protected profile data."),
    "WEB-006": CheckSpec("Role enforcement", "admin", ANALYST, "high",
                         "A lower-privileged role can retrieve the administrator-only record.",
                         "Enforce server-side role authorization before returning administrator-only data."),
    "WEB-007": CheckSpec("Sensitive response caching", "profile", ANALYST, "medium",
                         "Sensitive authenticated responses may be stored by caches.",
                         "Set Cache-Control: no-store on sensitive responses."),
    "WEB-008": CheckSpec("Diagnostic disclosure", "diagnostics", PUBLIC, "medium",
                         "Internal diagnostic fields may expose implementation details.",
                         "Return generic error responses and retain diagnostic details in protected server-side logs."),
}


def result(config: ScanConfig, check_id: str, status: CheckStatus, explanation: str, evidence: str = "") -> CheckResult:
    spec = SPECS[check_id]
    resource = config.login.login_path if spec.resource == "login" else getattr(config.resources, spec.resource)
    failed = status is CheckStatus.FAIL
    return CheckResult(check_id, spec.title, resource, spec.context, status, explanation, evidence,
                       spec.remediation if failed else "", spec.severity if failed else "", spec.rationale if failed else "")


def json_object(response: HttpResponse) -> dict | None:
    try:
        body = response.json()
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def record_present(body: dict | None, field: str) -> bool:
    """A configured key with meaningful data, not just a null/empty placeholder."""
    return body is not None and field in body and body[field] not in (None, "", [], {})


def is_success(response: HttpResponse) -> bool:
    return 200 <= response.status_code < 300


def is_missing(response: HttpResponse) -> bool:
    return response.status_code in {404, 410}


def http_evidence(response: HttpResponse) -> str:
    return f"HTTP {response.status_code}"


def missing_resource(config: ScanConfig, check_id: str, response: HttpResponse) -> CheckResult | None:
    if is_missing(response):
        return result(config, check_id, CheckStatus.INCONCLUSIVE, "Configured resource was not found; coverage is incomplete.", http_evidence(response))
    return None


def authentication_gap(config: ScanConfig, check_id: str, auth: AuthResult | None, expected: AuthContext) -> CheckResult | None:
    # Login is a prerequisite, not proof of the check's failure. Never copy an
    # arbitrary authentication error or raw response into the result.
    if auth is None or auth.context is not expected or not auth.verified or auth.client is None:
        state = auth.state.value if auth is not None and auth.context is expected else "unavailable"
        return result(config, check_id, CheckStatus.INCONCLUSIVE, f"Verified {expected.value} session was not established ({state}).")
    return None
