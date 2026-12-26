"""WEB-003 and WEB-004: assess only the verified analyst's session cookie."""

from ..auth import AuthResult
from ..config import ScanConfig
from ..models import AuthContext, CheckStatus
from .common import authentication_gap, result


def _observe(config, check_id, auth, attribute):
    if gap := authentication_gap(config, check_id, auth, AuthContext.ANALYST):
        return gap, None
    values = {getattr(cookie, attribute) for cookie in auth.cookie_attributes}
    if not values:
        return result(config, check_id, CheckStatus.INCONCLUSIVE, "The configured session cookie attributes could not be observed."), None
    if len(values) > 1:
        return result(config, check_id, CheckStatus.INCONCLUSIVE, "Multiple observed session cookie attributes conflict; the effective cookie policy is uncertain."), None
    return None, values.pop()


def check_web003(config: ScanConfig, auth: AuthResult | None):
    check_id = "WEB-003"
    gap, value = _observe(config, check_id, auth, "http_only")
    if gap:
        return gap
    if value is True:
        return result(config, check_id, CheckStatus.PASS, "The verified analyst session cookie declares HttpOnly. This does not prevent XSS itself.", "HttpOnly present")
    return result(config, check_id, CheckStatus.FAIL, "The verified analyst session cookie does not declare HttpOnly.", "HttpOnly absent")


def check_web004(config: ScanConfig, auth: AuthResult | None):
    check_id = "WEB-004"
    gap, value = _observe(config, check_id, auth, "same_site")
    if gap:
        return gap
    labels = {"lax": "Lax", "strict": "Strict", "none": "None", "": "absent"}
    evidence = "SameSite: " + labels.get(value, "invalid value (redacted)")
    if value in {"lax", "strict"}:
        return result(config, check_id, CheckStatus.PASS, "The explicit SameSite value satisfies the lab policy. SameSite is not a complete CSRF defense.", evidence)
    return result(config, check_id, CheckStatus.FAIL, "The session cookie does not explicitly declare Lax or Strict as required by the lab policy. Other applications may legitimately need SameSite=None.", evidence)
