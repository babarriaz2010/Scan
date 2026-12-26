import unittest
from unittest.mock import patch

import requests
from urllib3._collections import HTTPHeaderDict
from types import SimpleNamespace

from scanner.config import ScanConfig
from scanner.http_client import CookieAttributes, HttpClient, HttpClientError, OriginViolation


def response(status=200, headers=None, cookies=()):
    result = requests.Response()
    result.status_code = status
    result.headers.update(headers or {})
    result._content = b'{}'
    result._content_consumed = True
    raw_headers = HTTPHeaderDict()
    for cookie in cookies:
        raw_headers.add("Set-Cookie", cookie)
    result.raw = SimpleNamespace(headers=raw_headers)
    return result


class HttpClientTests(unittest.TestCase):
    def setUp(self):
        self.client = HttpClient(ScanConfig("http://127.0.0.1:8081", timeout=2))
        self.addCleanup(self.client.close)

    def test_timeout_and_automatic_redirects_disabled(self):
        with patch.object(self.client._session, "send", return_value=response()) as send:
            self.client.get("/catalog")
        prepared = send.call_args.args[0]
        self.assertEqual(prepared.url, "http://127.0.0.1:8081/catalog")
        self.assertEqual(send.call_args.kwargs, {"timeout": 2, "allow_redirects": False, "proxies": {}})
        self.assertFalse(self.client._session.trust_env)

    def test_same_origin_redirect(self):
        with patch.object(self.client._session, "send", side_effect=[
            response(302, {"Location": "/destination"}), response(200),
        ]) as send:
            self.assertEqual(self.client.get("/catalog").status_code, 200)
        self.assertEqual(send.call_args_list[1].args[0].url, "http://127.0.0.1:8081/destination")

    def test_login_redirect_is_recognized_without_retaining_query_values(self):
        with patch.object(self.client._session, "send", side_effect=[
            response(302, {"Location": "/login?next=private"}), response(200),
        ]):
            result = self.client.get("/private/profile")
        self.assertTrue(result.redirected_to_login)
        self.assertNotIn("next=private", repr(result))

    def test_redirect_to_unauthorized_origin_never_sent(self):
        for location in ("http://127.0.0.1:8082/", "https://127.0.0.1:8081/",
                         "//example.invalid/", "http://127.0.0.1:8081@other.invalid/",
                         "http://192.0.2.1/", "http://127.0.0.1:8081\\@other.invalid/"):
            with self.subTest(location=location), patch.object(
                self.client._session, "send", return_value=response(307, {"Location": location})
            ) as send:
                with self.assertRaises(OriginViolation):
                    self.client.post_form("/login", {"password": "synthetic-secret"})
                self.assertEqual(send.call_count, 1)

    def test_absolute_resource_never_sent(self):
        with patch.object(self.client._session, "send") as send:
            with self.assertRaises(OriginViolation):
                self.client.get("http://example.invalid/catalog")
            send.assert_not_called()

    def test_redirect_limit(self):
        with patch.object(self.client._session, "send", return_value=response(302, {"Location": "/catalog"})) as send:
            with self.assertRaisesRegex(HttpClientError, "Redirect limit"):
                self.client.get("/catalog")
            self.assertEqual(send.call_count, self.client.MAX_REDIRECTS + 1)

    def test_form_redirect_drops_body_for_303(self):
        with patch.object(self.client._session, "send", side_effect=[response(303, {"Location": "/next"}), response()]) as send:
            self.client.post_form("/login", {"password": "synthetic-secret"})
        next_request = send.call_args_list[1].args[0]
        self.assertEqual(next_request.method, "GET")
        self.assertIsNone(next_request.body)

    def test_public_requests_discard_session_cookies(self):
        self.client._session.cookies.set("lab_session", "synthetic-token", domain="127.0.0.1", path="/")
        with patch.object(self.client._session, "send", return_value=response()) as send:
            self.client.get("/private/profile")
        self.assertNotIn("Cookie", send.call_args.args[0].headers)

    def test_http_500_is_a_response_not_transport_failure(self):
        with patch.object(self.client._session, "send", return_value=response(500)):
            self.assertEqual(self.client.get("/diagnostics").status_code, 500)

    def test_transport_error_is_sanitized(self):
        for error in (requests.Timeout("synthetic-secret"), requests.ConnectionError("synthetic-secret")):
            with self.subTest(error=type(error)), patch.object(self.client._session, "send", side_effect=error):
                with self.assertRaises(HttpClientError) as caught:
                    self.client.get("/catalog")
                self.assertNotIn("synthetic-secret", str(caught.exception))

    def test_only_configured_cookie_attributes_retained(self):
        raw = response(cookies=("other=secret; HttpOnly; SameSite=Strict",
                                "lab_session=synthetic-token; Path=/; SameSite=Lax"))
        with patch.object(self.client._session, "send", return_value=raw):
            result = self.client.get("/catalog")
        self.assertEqual(result.session_cookies, (CookieAttributes(False, "lax"),))
        self.assertNotIn("synthetic-token", repr(result))
