"""Shared, credential-free data contracts for the API and reports."""

from dataclasses import dataclass
from enum import Enum


class CheckStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"
    NOT_APPLICABLE = "not_applicable"


class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class AuthContext(str, Enum):
    PUBLIC = "public"
    ANALYST = "analyst"
    ADMIN = "admin"


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    title: str
    resource: str
    auth_context: AuthContext
    status: CheckStatus
    explanation: str
    evidence: str = ""
    remediation: str = ""
    severity: str = ""
    rationale: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "auth_context", AuthContext(self.auth_context))
        object.__setattr__(self, "status", CheckStatus(self.status))
        if self.status is CheckStatus.FAIL and not (self.severity.strip() and self.rationale.strip()):
            raise ValueError("Failed checks require severity and rationale")

    def to_dict(self) -> dict:
        data = {
            "check_id": self.check_id,
            "title": self.title,
            "resource": self.resource,
            "auth_context": self.auth_context.value,
            "status": self.status.value,
            "evidence": self.evidence,
            "explanation": self.explanation,
            "remediation": self.remediation,
        }
        if self.status is CheckStatus.FAIL:
            data.update(severity=self.severity, rationale=self.rationale)
        return data


@dataclass(frozen=True)
class ScanResult:
    scan_id: str
    status: ScanStatus
    results: tuple[CheckResult, ...] = ()
    total_checks: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "status", ScanStatus(self.status))
        object.__setattr__(self, "results", tuple(self.results))
        ids = [result.check_id for result in self.results]
        if len(ids) != len(set(ids)):
            raise ValueError("A scan must contain at most one result per check ID")
        if self.total_checks is not None and self.total_checks < len(self.results):
            raise ValueError("Total checks cannot be smaller than the number of results")

    def to_dict(self) -> dict:
        data = {
            "scan_id": self.scan_id,
            "status": self.status.value,
            "results": [result.to_dict() for result in self.results],
        }
        if self.total_checks is not None:
            data["total_checks"] = self.total_checks
        return data
