import unittest

from scanner.config import (
    Credentials, LoginSettings, ResourcePaths, ScanConfig, ScanMode,
    normalize_origin, validate_resource_path,
)


class ConfigTests(unittest.TestCase):
    def test_default_configuration(self):
        config = ScanConfig("http://127.0.0.1:8081/")
        self.assertEqual(config.origin, "http://127.0.0.1:8081")
        self.assertEqual(config.mode, ScanMode.PUBLIC)
        self.assertEqual(config.resources.catalog, "/catalog")
        self.assertEqual(config.login.verification_path, "/whoami")

    def test_custom_resources_and_login_settings(self):
        config = ScanConfig(
            "http://127.0.0.1:8082", mode="full",
            resources=ResourcePaths(catalog="/products", profile="/account"),
            login=LoginSettings(login_path="/signin", username_field="email",
                                verification_path="/identity", role_field="group"),
            profile_field="account", admin_record_field="record",
        )
        self.assertEqual(config.mode, ScanMode.FULL)
        self.assertEqual(config.resources.profile, "/account")
        self.assertEqual(config.login.username_field, "email")
        self.assertEqual(config.login.role_field, "group")
        self.assertEqual(config.profile_field, "account")

    def test_origin_normalization(self):
        self.assertEqual(normalize_origin("http://127.0.0.1:80/"), "http://127.0.0.1")
        self.assertEqual(normalize_origin("https://[::1]:443"), "https://[::1]")

    def test_invalid_origins_rejected_without_network(self):
        for value in ("https://example.invalid", "http://192.0.2.1", "http://localhost",
                      "http://127.0.0.1@invalid.example", "http://user@127.0.0.1",
                      "http://127.0.0.1/path", "http://127.0.0.1?", "http://127.0.0.1#",
                      "http://127.0.0.1:0", "http://127.0.0.1:99999", "http://127.0.0.1:",
                      "file:///etc/passwd", "http://127.0.0.1\n", "http://[::1%zone]"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_origin(value)

    def test_invalid_paths_rejected(self):
        for value in ("catalog", "//example.invalid/catalog", "https://example.invalid",
                      "/a\\b", "/a b", "/a?token=secret", "/a#section", "/a\n"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_resource_path(value)

    def test_invalid_timeouts_rejected(self):
        for value in (0, -1, float("nan"), float("inf"), 61, True, "5"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ScanConfig("http://127.0.0.1:8081", timeout=value)

    def test_invalid_login_settings(self):
        with self.assertRaises(ValueError):
            LoginSettings(username_field="password")
        with self.assertRaises(ValueError):
            LoginSettings(analyst_role="admin")

    def test_credential_repr(self):
        credentials = Credentials("test-user", "test-password")
        config = ScanConfig("http://127.0.0.1:8081", analyst=credentials)
        for value in (repr(credentials), repr(config)):
            self.assertNotIn("test-user", value)
            self.assertNotIn("test-password", value)
