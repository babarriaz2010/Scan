"""WEB-001 and WEB-002: evaluate the configured public HTML resource."""

import re

from ..config import ScanConfig
from ..http_client import HttpResponse
from ..models import CheckStatus
from .common import http_evidence, is_success, missing_resource, result


_HOST_SOURCE = re.compile(r"(?:(?:https?)://)?(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?::(?:\d+|\*))?(?:/[^\s]*)?", re.IGNORECASE)
_BROAD_SOURCE = re.compile(r"(?:[a-z][a-z0-9+.-]*:|(?:https?://)?\*(?::(?:\d+|\*))?(?:/[^\s]*)?)", re.IGNORECASE)


def _catalog_gap(config, check_id, response):
    gap = missing_resource(config, check_id, response)
    if gap:
        return gap
    media_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    if not is_success(response) or response.status_code in {204, 205} or media_type not in {"text/html", "application/xhtml+xml"}:
        return result(config, check_id, CheckStatus.INCONCLUSIVE,
                      "Expected public HTML response was not established.", http_evidence(response))
    return None


def _framing_policies(header: str) -> list[tuple[str, str]]:
    """Return policy assessment and safe evidence for each enforced directive.

    Multiple CSP policies are enforced together. Within a single policy the
    first occurrence of a directive takes precedence. Unknown sources are
    treated conservatively, rather than pretending to be a full CSP parser.
    """
    policies = []
    for policy in header.split(","):
        for directive in policy.split(";"):
            tokens = directive.strip().split()
            if not tokens or tokens[0].lower() != "frame-ancestors":
                continue
            sources = [token.lower() for token in tokens[1:]]
            labels = []
            for source in sources:
                if source in {"'none'", "'self'", "*", "http:", "https:"}:
                    labels.append(source)
                elif _BROAD_SOURCE.fullmatch(source):
                    labels.append("[broad source]")
                elif _HOST_SOURCE.fullmatch(source):
                    labels.append("[specific host source]")
                else:
                    labels.append("[unrecognized source]")
            evidence = "frame-ancestors " + (" ".join(labels) if labels else "[empty]")
            effective = [source for source in sources if source != "'none'"]
            if sources == ["'none'"]:
                state = "restrictive"
            elif any(_BROAD_SOURCE.fullmatch(source) for source in effective):
                state = "broad"
            elif effective and all(source == "'self'" or _HOST_SOURCE.fullmatch(source) for source in effective):
                state = "restrictive"
            else:
                state = "uncertain"
            policies.append((state, evidence))
            break
    return policies


def check_web001(config: ScanConfig, response: HttpResponse):
    check_id = "WEB-001"
    if gap := _catalog_gap(config, check_id, response):
        return gap
    policies = _framing_policies(response.headers.get("Content-Security-Policy", ""))
    xfo = response.headers.get("X-Frame-Options", "").strip().upper()
    xfo_valid = xfo in {"DENY", "SAMEORIGIN"}
    xfo_label = xfo if xfo_valid else ("[unrecognized or conflicting value]" if xfo else "absent")
    evidence = "CSP: " + ("; ".join(item[1] for item in policies) or "no enforced frame-ancestors") + "; X-Frame-Options: " + xfo_label
    if any(state == "restrictive" for state, _ in policies):
        return result(config, check_id, CheckStatus.PASS,
                      "An enforced frame-ancestors restriction was observed. This is a header check, not a browser clickjacking test; explicitly allowed origins may still frame the page.", evidence)
    if any(state == "uncertain" for state, _ in policies):
        return result(config, check_id, CheckStatus.INCONCLUSIVE,
                      "The enforced framing directive could not be interpreted reliably. CSP may supersede X-Frame-Options; browser behavior was not tested.", evidence)
    if policies:
        return result(config, check_id, CheckStatus.FAIL,
                      "Enforced frame-ancestors is overly broad and can supersede X-Frame-Options in supporting browsers. Browser framing was not tested.", evidence)
    if xfo_valid:
        return result(config, check_id, CheckStatus.PASS,
                      "An appropriate X-Frame-Options value was observed. Browser enforcement and actual framing were not tested.", evidence)
    return result(config, check_id, CheckStatus.FAIL,
                  "No enforced framing restriction was established. Report-only CSP does not enforce framing; browser behavior was not tested.", evidence)


def check_web002(config: ScanConfig, response: HttpResponse):
    check_id = "WEB-002"
    if gap := _catalog_gap(config, check_id, response):
        return gap
    observed = response.headers.get("X-Content-Type-Options")
    if observed is not None and observed.strip().lower() == "nosniff":
        return result(config, check_id, CheckStatus.PASS, "Required header present.", "nosniff")
    evidence = "X-Content-Type-Options absent" if observed is None else "X-Content-Type-Options present; value is not nosniff (unrecognized value redacted)"
    return result(config, check_id, CheckStatus.FAIL, "The response does not declare the required nosniff value.", evidence)
