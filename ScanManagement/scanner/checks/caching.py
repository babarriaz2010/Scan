"""WEB-007: enforce the lab's no-store policy on authenticated profile data."""

from urllib.request import parse_http_list

from ..auth import AuthResult
from ..config import ScanConfig
from ..http_client import HttpResponse
from ..models import AuthContext, CheckStatus
from .common import authentication_gap, http_evidence, is_success, json_object, missing_resource, record_present, result


def check_web007(config: ScanConfig, auth: AuthResult | None, response: HttpResponse | None):
    check_id = "WEB-007"
    if gap := authentication_gap(config, check_id, auth, AuthContext.ANALYST):
        return gap
    if response is None:
        return result(config, check_id, CheckStatus.INCONCLUSIVE, "Authenticated profile response unavailable.")
    if gap := missing_resource(config, check_id, response):
        return gap
    if not is_success(response) or not record_present(json_object(response), config.profile_field):
        return result(config, check_id, CheckStatus.INCONCLUSIVE, "Authenticated protected profile was not established.", http_evidence(response))
    header = response.headers.get("Cache-Control")
    directives = {item.strip().lower() for item in parse_http_list(header or "")}
    if "no-store" in directives:
        return result(config, check_id, CheckStatus.PASS, "The authenticated sensitive response declares the required no-store directive.", "Cache-Control: no-store present")
    observed = sorted({item.split("=", 1)[0].strip() for item in directives} & {"public", "private", "no-cache", "max-age", "s-maxage", "must-revalidate", "no-store"})
    evidence = "Cache-Control absent" if header is None else "Cache-Control: required no-store missing; observed directive names: " + (", ".join(observed) or "none recognized")
    return result(config, check_id, CheckStatus.FAIL, "The authenticated sensitive response does not declare a valid no-store directive. Other caching directives do not satisfy the lab policy.", evidence)
