"""Configuration for an authorized local assessment; no network I/O."""

from dataclasses import dataclass, field
from enum import Enum
from ipaddress import ip_address
from math import isfinite
from urllib.parse import urlsplit


class ScanMode(str, Enum):
    PUBLIC = "public"
    FULL = "full"


def normalize_origin(value: str) -> str:
    """Accept only an HTTP(S) origin on a literal loopback IP address."""
    if not isinstance(value, str) or not value or any(
        ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value
    ) or any(ch in value for ch in "\\?#"):
        raise ValueError("Invalid target origin")
    try:
        parsed = urlsplit(value)
        address = ip_address(parsed.hostname or "")
        port = parsed.port
    except ValueError:
        raise ValueError("Target must be a valid literal loopback origin") from None
    if (
        parsed.scheme not in {"http", "https"}
        or not address.is_loopback
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.netloc.endswith(":")
        or port == 0
        or "%" in parsed.netloc
    ):
        raise ValueError("Target must be a literal loopback HTTP(S) origin")
    host = f"[{address}]" if address.version == 6 else str(address)
    default_port = 443 if parsed.scheme == "https" else 80
    suffix = f":{port}" if port is not None and port != default_port else ""
    return f"{parsed.scheme}://{host}{suffix}"


def validate_resource_path(value: str) -> str:
    """Require an origin-relative resource path, never a URL or fragment."""
    if (
        not isinstance(value, str)
        or not value.startswith("/")
        or value.startswith("//")
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)
        or any(ch in value for ch in "\\?#")
    ):
        raise ValueError("Resource must be an absolute path without query or fragment")
    return value


def _require_name(value: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Configuration field names and roles must not be empty")


@dataclass(frozen=True)
class ResourcePaths:
    catalog: str = "/catalog"
    profile: str = "/private/profile"
    admin: str = "/admin"
    diagnostics: str = "/diagnostics"

    def __post_init__(self) -> None:
        for path in (self.catalog, self.profile, self.admin, self.diagnostics):
            validate_resource_path(path)


@dataclass(frozen=True)
class LoginSettings:
    login_path: str = "/login"
    verification_path: str = "/whoami"
    username_field: str = "username"
    password_field: str = "password"
    authenticated_field: str = "authenticated"
    role_field: str = "role"
    session_cookie: str = "lab_session"
    analyst_role: str = "analyst"
    admin_role: str = "admin"

    def __post_init__(self) -> None:
        validate_resource_path(self.login_path)
        validate_resource_path(self.verification_path)
        for name in (self.username_field, self.password_field,
                     self.authenticated_field, self.role_field,
                     self.session_cookie, self.analyst_role, self.admin_role):
            _require_name(name)
        if self.username_field == self.password_field:
            raise ValueError("Username and password form fields must differ")
        if self.analyst_role == self.admin_role:
            raise ValueError("Analyst and administrator roles must differ")


@dataclass(frozen=True)
class Credentials:
    # Exclude both values from repr; never serialize this object into reports.
    username: str = field(repr=False)
    password: str = field(repr=False)


@dataclass(frozen=True)
class ScanConfig:
    origin: str
    mode: ScanMode = ScanMode.PUBLIC
    resources: ResourcePaths = field(default_factory=ResourcePaths)
    login: LoginSettings = field(default_factory=LoginSettings)
    analyst: Credentials | None = field(default=None, repr=False)
    admin: Credentials | None = field(default=None, repr=False)
    timeout: float = 5.0
    profile_field: str = "profile"
    admin_record_field: str = "admin_record"

    def __post_init__(self) -> None:
        object.__setattr__(self, "origin", normalize_origin(self.origin))
        object.__setattr__(self, "mode", ScanMode(self.mode))
        if isinstance(self.timeout, bool) or not isinstance(self.timeout, (int, float)) or not isfinite(self.timeout) or not 0 < self.timeout <= 60:
            raise ValueError("Timeout must be greater than zero and at most 60 seconds")
        _require_name(self.profile_field)
        _require_name(self.admin_record_field)
