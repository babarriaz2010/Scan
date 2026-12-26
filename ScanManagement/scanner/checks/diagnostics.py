"""WEB-008: detect the designated JSON diagnostic field, not HTTP 500 alone."""

from ..config import ScanConfig
from ..http_client import HttpResponse
from ..models import CheckStatus
from .common import http_evidence, json_object, missing_resource, result


def check_web008(config: ScanConfig, response: HttpResponse):
    check_id = "WEB-008"
    body = json_object(response)
    evidence = http_evidence(response)
    if body is not None and "debug_trace" in body:
        return result(config, check_id, CheckStatus.FAIL, "The designated diagnostic field is present in the response.", evidence + "; debug_trace field present (value omitted)")
    if gap := missing_resource(config, check_id, response):
        return gap
    if body is not None and isinstance(body.get("error"), str) and body["error"].strip():
        return result(config, check_id, CheckStatus.PASS, "A generic error response did not contain the designated debug_trace field. Other forms of diagnostic leakage are outside this check.", evidence + "; generic error field present")
    return result(config, check_id, CheckStatus.INCONCLUSIVE, "Neither the designated diagnostic field nor a recognizable generic error was observed; HTTP status alone is insufficient.", evidence)
