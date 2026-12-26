"""Authenticate each role independently and retain only safe cookie metadata."""

from dataclasses import dataclass, field
from enum import Enum

from .config import ScanConfig
from .http_client import CookieAttributes, HttpClient, HttpClientError
from .models import AuthContext


class AuthState(str, Enum):
    VERIFIED = "verified"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"


@dataclass(frozen=True)
class AuthResult:
    context: AuthContext
    state: AuthState
    explanation: str
    client: HttpClient | None = field(default=None, repr=False)
    cookie_attributes: tuple[CookieAttributes, ...] = ()

    @property
    def verified(self) -> bool:
        return self.state is AuthState.VERIFIED

    def close(self) -> None:
        if self.client is not None:
            self.client.close()


def _json_object(response) -> dict | None:
    try:
        body = response.json()
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def authenticate(config: ScanConfig, context: AuthContext) -> AuthResult:
    """Return a verified role session or a safe explanation of the coverage gap."""
    context = AuthContext(context)
    if context not in {AuthContext.ANALYST, AuthContext.ADMIN}:
        raise ValueError("Authentication requires an analyst or admin context")
    settings = config.login
    credentials = config.analyst if context is AuthContext.ANALYST else config.admin
    expected_role = settings.analyst_role if context is AuthContext.ANALYST else settings.admin_role
    if credentials is None or not credentials.username or not credentials.password:
        return AuthResult(context, AuthState.INCONCLUSIVE, "Credentials were not supplied")
    client = HttpClient(config, persist_cookies=True)
    keep_client = False
    try:
        login = client.post_form(settings.login_path, {
            settings.username_field: credentials.username,
            settings.password_field: credentials.password,
        })
        body = _json_object(login)
        if not 200 <= login.status_code < 300 or body is None or body.get(settings.authenticated_field) is not True:
            return AuthResult(context, AuthState.INCONCLUSIVE, "Login success could not be established")
        if not client.has_session_cookie():
            return AuthResult(context, AuthState.INCONCLUSIVE, "Configured session cookie was not established")
        verification = client.get(settings.verification_path)
        identity = _json_object(verification)
        if not 200 <= verification.status_code < 300 or identity is None or identity.get(settings.role_field) != expected_role:
            return AuthResult(context, AuthState.INCONCLUSIVE, "Expected role could not be verified")
        if not client.has_session_cookie():
            return AuthResult(context, AuthState.INCONCLUSIVE, "Session cookie was not retained after verification")
        keep_client = True
        return AuthResult(context, AuthState.VERIFIED, "Login and expected role verified",
                          client, login.session_cookies + verification.session_cookies)
    except HttpClientError as exc:
        return AuthResult(context, AuthState.ERROR, str(exc))
    finally:
        if not keep_client:
            client.close()
