import unittest
from unittest.mock import Mock, patch

from scanner.auth import AuthState, authenticate
from scanner.config import Credentials, LoginSettings, ScanConfig
from scanner.http_client import CookieAttributes, HttpClientError
from scanner.models import AuthContext


def reply(body, status=200, cookies=()):
    result = Mock(status_code=status, session_cookies=cookies)
    result.json.return_value = body
    return result


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.config = ScanConfig("http://127.0.0.1:8081", mode="full",
                                 analyst=Credentials("test-analyst", "test-password"),
                                 admin=Credentials("test-admin", "other-password"))

    def test_missing_credentials_is_inconclusive_without_request(self):
        with patch("scanner.auth.HttpClient") as factory:
            result = authenticate(ScanConfig(self.config.origin), AuthContext.ANALYST)
        self.assertEqual(result.state, AuthState.INCONCLUSIVE)
        factory.assert_not_called()

    def test_http_200_failed_login_never_verifies_role(self):
        with patch("scanner.auth.HttpClient") as factory:
            client = factory.return_value
            client.post_form.return_value = reply({"authenticated": False})
            result = authenticate(self.config, AuthContext.ANALYST)
        self.assertEqual(result.state, AuthState.INCONCLUSIVE)
        client.get.assert_not_called()
        client.close.assert_called_once()
        self.assertIsNone(result.client)

    def test_wrong_role_not_verified(self):
        with patch("scanner.auth.HttpClient") as factory:
            client = factory.return_value
            client.post_form.return_value = reply({"authenticated": True})
            client.has_session_cookie.return_value = True
            client.get.return_value = reply({"role": "admin"})
            result = authenticate(self.config, AuthContext.ANALYST)
        self.assertFalse(result.verified)
        client.close.assert_called_once()

    def test_missing_session_cookie_not_verified(self):
        with patch("scanner.auth.HttpClient") as factory:
            client = factory.return_value
            client.post_form.return_value = reply({"authenticated": True})
            client.has_session_cookie.return_value = False
            result = authenticate(self.config, AuthContext.ANALYST)
        self.assertEqual(result.state, AuthState.INCONCLUSIVE)
        client.get.assert_not_called()

    def test_custom_fields_and_successful_auth(self):
        config = ScanConfig(self.config.origin, analyst=self.config.analyst,
                            login=LoginSettings(login_path="/signin", verification_path="/identity",
                                                username_field="email", password_field="secret",
                                                authenticated_field="ok", role_field="group",
                                                analyst_role="reader"))
        attrs = (CookieAttributes(True, "lax"),)
        with patch("scanner.auth.HttpClient") as factory:
            client = factory.return_value
            client.post_form.return_value = reply({"ok": True}, cookies=attrs)
            client.has_session_cookie.return_value = True
            client.get.return_value = reply({"group": "reader"})
            result = authenticate(config, AuthContext.ANALYST)
        self.assertTrue(result.verified)
        self.assertEqual(result.cookie_attributes, attrs)
        factory.assert_called_once_with(config, persist_cookies=True)
        client.post_form.assert_called_once_with("/signin", {"email": "test-analyst", "secret": "test-password"})
        client.get.assert_called_once_with("/identity")
        self.assertNotIn("test-password", repr(result))
        result.close()
        client.close.assert_called_once()

    def test_analyst_and_admin_use_separate_clients(self):
        clients = [Mock(), Mock()]
        for client, role in zip(clients, ("analyst", "admin")):
            client.post_form.return_value = reply({"authenticated": True})
            client.has_session_cookie.return_value = True
            client.get.return_value = reply({"role": role})
        with patch("scanner.auth.HttpClient", side_effect=clients):
            analyst = authenticate(self.config, AuthContext.ANALYST)
            admin = authenticate(self.config, AuthContext.ADMIN)
        self.assertTrue(analyst.verified and admin.verified)
        self.assertIsNot(analyst.client, admin.client)
        analyst.close()
        admin.close()

    def test_technical_error_is_distinct_from_failed_login(self):
        with patch("scanner.auth.HttpClient") as factory:
            client = factory.return_value
            client.post_form.side_effect = HttpClientError("Request timed out")
            result = authenticate(self.config, AuthContext.ADMIN)
        self.assertEqual(result.state, AuthState.ERROR)
        self.assertEqual(result.explanation, "Request timed out")
        client.close.assert_called_once()
