"""Guarded HTTP transport for the supplied loopback assessment lab."""

from dataclasses import dataclass, field
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urljoin, urlsplit

import requests

from .config import ScanConfig, normalize_origin, validate_resource_path


class HttpClientError(Exception):
    """Safe transport error; never embeds a raw URL, body or cookie."""


class OriginViolation(HttpClientError):
    """A request or redirect would leave the authorized origin."""


@dataclass(frozen=True)
class CookieAttributes:
    http_only: bool
    same_site: str


def _session_cookie_attributes(response: requests.Response, name: str) -> tuple[CookieAttributes, ...]:
    # Do not split a combined Set-Cookie header on commas (Expires uses commas).
    raw_headers = getattr(response.raw, "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        values = raw_headers.getlist("Set-Cookie")
    else:
        value = response.headers.get("Set-Cookie")
        values = [value] if value else []
    observations = []
    for value in values:
        cookie = SimpleCookie()
        try:
            cookie.load(value)
        except CookieError:
            continue
        if name in cookie:
            morsel = cookie[name]
            same_site = morsel["samesite"].lower()
            # Retain only known labels, never arbitrary server-supplied values.
            if same_site not in {"", "lax", "strict", "none"}:
                same_site = "invalid"
            observations.append(CookieAttributes(bool(morsel["httponly"]), same_site))
    return tuple(observations)


@dataclass(frozen=True)
class HttpResponse:
    _response: requests.Response = field(repr=False)
    session_cookies: tuple[CookieAttributes, ...] = ()
    redirected_to_login: bool = False

    @property
    def status_code(self) -> int:
        return self._response.status_code

    @property
    def headers(self):
        """Untrusted headers: checks must select and sanitize specific evidence."""
        return self._response.headers

    def json(self):
        return self._response.json()


class HttpClient:
    MAX_REDIRECTS = 5
    REDIRECT_CODES = {301, 302, 303, 307, 308}

    def __init__(self, config: ScanConfig, *, persist_cookies: bool = False):
        self._origin = config.origin
        self._timeout = config.timeout
        self._cookie_name = config.login.session_cookie
        self._login_path = config.login.login_path
        self._persist_cookies = persist_cookies
        self._session = requests.Session()
        # No proxy, .netrc authentication or environment-controlled CA settings.
        self._session.trust_env = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self) -> None:
        self._session.cookies.clear()
        self._session.close()

    def has_session_cookie(self) -> bool:
        return any(cookie.name == self._cookie_name and bool(cookie.value)
                   and not cookie.is_expired() for cookie in self._session.cookies)

    def _validate_url(self, url: str) -> None:
        try:
            if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url) or "\\" in url:
                raise ValueError
            parts = urlsplit(url)
            actual = normalize_origin(f"{parts.scheme}://{parts.netloc}")
            if actual != self._origin:
                raise ValueError
        except ValueError:
            raise OriginViolation("Request blocked: destination is not the authorized origin") from None

    def get(self, path: str) -> HttpResponse:
        return self._request("GET", path)

    def post_form(self, path: str, data: dict[str, str]) -> HttpResponse:
        return self._request("POST", path, data)

    def _request(self, method: str, path: str, data: dict[str, str] | None = None) -> HttpResponse:
        try:
            validate_resource_path(path)
        except ValueError:
            raise OriginViolation("Request blocked: invalid resource path") from None
        url = self._origin + path
        cookies: list[CookieAttributes] = []
        for hop in range(self.MAX_REDIRECTS + 1):
            self._validate_url(url)
            if not self._persist_cookies:
                self._session.cookies.clear()
            try:
                prepared = self._session.prepare_request(requests.Request(method, url, data=data))
                self._validate_url(prepared.url)
                response = self._session.send(prepared, timeout=self._timeout,
                                              allow_redirects=False, proxies={})
            except requests.Timeout:
                raise HttpClientError("Request timed out") from None
            except requests.RequestException:
                raise HttpClientError("HTTP request failed") from None
            cookies.extend(_session_cookie_attributes(response, self._cookie_name))
            location = response.headers.get("Location")
            if response.status_code not in self.REDIRECT_CODES or not location:
                redirected_to_login = hop > 0 and path != self._login_path and urlsplit(prepared.url).path == self._login_path
                return HttpResponse(response, tuple(cookies), redirected_to_login)
            response.close()
            if hop == self.MAX_REDIRECTS:
                raise HttpClientError("Redirect limit exceeded")
            if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in location) or "\\" in location:
                raise OriginViolation("Request blocked: invalid redirect destination")
            try:
                url = urljoin(url, location)
            except ValueError:
                raise OriginViolation("Request blocked: invalid redirect destination") from None
            self._validate_url(url)
            # Match normal form-login redirect semantics. 307/308 preserve method/body.
            if response.status_code in {301, 302, 303} and method == "POST":
                method, data = "GET", None
        raise HttpClientError("Redirect limit exceeded")
