"""WEB-005 and WEB-006: require evidence of denial or protected data."""

from ..auth import AuthResult
from ..config import ScanConfig
from ..http_client import HttpResponse
from ..models import AuthContext, CheckStatus
from .common import authentication_gap, http_evidence, is_success, json_object, missing_resource, record_present, result


def check_web005(config: ScanConfig, response: HttpResponse):
    check_id = "WEB-005"
    if record_present(json_object(response), config.profile_field):
        return result(config, check_id, CheckStatus.FAIL, "The unauthenticated request returned protected profile data.", http_evidence(response) + "; protected profile field present")
    if gap := missing_resource(config, check_id, response):
        return gap
    if response.status_code in {401, 403}:
        return result(config, check_id, CheckStatus.PASS, "The unauthenticated request was denied.", http_evidence(response))
    if response.redirected_to_login and is_success(response):
        return result(config, check_id, CheckStatus.PASS, "The unauthenticated request was redirected to the configured login page.", http_evidence(response) + "; login redirect observed")
    return result(config, check_id, CheckStatus.INCONCLUSIVE, "Neither explicit denial nor disclosure of the configured protected profile was established.", http_evidence(response))


def check_web006(config: ScanConfig, admin_auth: AuthResult | None, analyst_auth: AuthResult | None,
                 admin_response: HttpResponse | None, analyst_response: HttpResponse | None):
    check_id = "WEB-006"
    for auth, role in ((admin_auth, AuthContext.ADMIN), (analyst_auth, AuthContext.ANALYST)):
        if gap := authentication_gap(config, check_id, auth, role):
            return gap
    if admin_response is None:
        return result(config, check_id, CheckStatus.INCONCLUSIVE, "Administrator baseline response unavailable.")
    if gap := missing_resource(config, check_id, admin_response):
        return gap
    admin_body = json_object(admin_response)
    if not is_success(admin_response) or not record_present(admin_body, config.admin_record_field):
        return result(config, check_id, CheckStatus.INCONCLUSIVE, "Administrator access to the protected record was not established.", http_evidence(admin_response))
    if analyst_response is None:
        return result(config, check_id, CheckStatus.INCONCLUSIVE, "Analyst comparison response unavailable.")
    evidence = f"Administrator {http_evidence(admin_response)}; analyst {http_evidence(analyst_response)}"
    analyst_body = json_object(analyst_response)
    if record_present(analyst_body, config.admin_record_field):
        admin_record = admin_body[config.admin_record_field]
        analyst_record = analyst_body[config.admin_record_field]
        if type(analyst_record) is type(admin_record) and analyst_record == admin_record:
            return result(config, check_id, CheckStatus.FAIL, "The verified analyst received the same restricted record as the verified administrator.", evidence + "; restricted record matched (value omitted)")
        return result(config, check_id, CheckStatus.INCONCLUSIVE, "The analyst received a configured record field, but it did not match the administrator baseline.", evidence)
    if gap := missing_resource(config, check_id, analyst_response):
        return gap
    if analyst_response.status_code in {401, 403}:
        return result(config, check_id, CheckStatus.PASS, "Administrator access was confirmed and the verified analyst was denied the restricted record.", evidence)
    return result(config, check_id, CheckStatus.INCONCLUSIVE, "Analyst response established neither denial nor access to the administrator record.", evidence)
