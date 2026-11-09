import os
import tempfile
import unittest
from unittest.mock import patch

_data = tempfile.TemporaryDirectory()
os.environ["DATA_DIR"] = _data.name

from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.security import password_hash


class ApiSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client_context = TestClient(app)
        cls.client = cls.client_context.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client_context.__exit__(None, None, None)

    def test_add_unlock_and_code(self):
        account_id = db.create_account(
            "Test Account",
            password_hash("123"),
            {"seed": "JBSWY3DPEHPK3PXP"},
        )

        response = self.client.post(
            f"/api/accounts/{account_id}/unlock",
            json={"password": "123"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        token = response.json()["token"]

        response = self.client.get(
            f"/api/accounts/{account_id}/code",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(len(response.json()["code"]), 6)

        response = self.client.delete(
            f"/api/accounts/{account_id}",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 409, response.text)

        response = self.client.delete(
            f"/api/accounts/{account_id}?local_only=true",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(any(row["id"] == account_id for row in self.client.get("/api/accounts").json()))

    def test_extension_add_status_and_remove(self):
        identity = {"sub": "extension-puuid"}
        user = {"puuid": "extension-puuid"}
        with (
            patch("app.riot.mint_access_token", return_value="riot-token"),
            patch("app.riot.fetch_identity", return_value=identity),
            patch("app.riot.fetch_user", return_value=user),
            patch("app.riot.verify_mobile_mfa"),
            patch("app.riot.disable_mobile_mfa"),
        ):
            response = self.client.post(
                "/api/extension/status", json={"sso": {"ssid": "session"}}
            )
            self.assertEqual(response.status_code, 200, response.text)
            self.assertFalse(response.json()["exists"])

            response = self.client.post(
                "/api/extension/accounts",
                json={
                    "name": "Extension Account",
                    "puuid": "extension-puuid",
                    "seed": "JBSWY3DPEHPK3PXP",
                    "password": "123",
                    "sso": {"ssid": "session"},
                    "account_cookies": {"sid": "account-session"},
                    "account_csrf": "csrf-token",
                },
            )
            self.assertEqual(response.status_code, 200, response.text)

            response = self.client.post(
                "/api/extension/status", json={"sso": {"ssid": "session"}}
            )
            self.assertTrue(response.json()["exists"])
            self.assertEqual(len(response.json()["code"]), 6)

            response = self.client.post(
                "/api/extension/accounts/remove",
                json={
                    "sso": {"ssid": "session"},
                    "account_cookies": {"sid": "account-session"},
                    "account_csrf": "csrf-token",
                },
            )
            self.assertEqual(response.status_code, 200, response.text)

    def test_unlock_removes_account_when_riot_mobile_was_disabled(self):
        account_id = db.create_account(
            "Disabled MFA Account",
            password_hash("123"),
            {
                "seed": "JBSWY3DPEHPK3PXP",
                "account_cookies": {"sid": "account-session"},
                "account_csrf": "csrf-token",
            },
        )
        with (
            patch("app.riot.fetch_csrf", return_value="fresh-csrf"),
            patch("app.riot.mobile_mfa_enabled", return_value=False),
        ):
            response = self.client.post(
                f"/api/accounts/{account_id}/unlock", json={"password": "123"}
            )
        self.assertEqual(response.status_code, 410, response.text)
        self.assertIsNone(db.account_row(account_id))

    def test_quick_unlock(self):
        db.create_account("Test#Quick", password_hash("123"), {"seed": "JBSWY3DPEHPK3PXP"})

        response = self.client.post(
            "/api/quick-unlock",
            json={"username": "test#quick", "password": "123"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        self.assertEqual(data["name"], "Test#Quick")
        self.assertIn("token", data)

        response = self.client.post(
            "/api/quick-unlock",
            json={"username": "Test#Quick", "password": "wrong"},
        )
        self.assertEqual(response.status_code, 401, response.text)

        response = self.client.post(
            "/api/quick-unlock",
            json={"username": "missing#name", "password": "123"},
        )
        self.assertEqual(response.status_code, 401, response.text)

    def test_rate_limit_cooldown(self):
        from fastapi import HTTPException

        import app.main as main_module

        key = "test:rate-limit"
        main_module._attempts.clear()
        for _ in range(main_module.MAX_ATTEMPTS):
            main_module.failed_attempt(key)
        with self.assertRaises(HTTPException) as exc:
            main_module.check_attempts(key)
        self.assertEqual(exc.exception.status_code, 429)
        self.assertIn("Try again", exc.exception.detail)
        main_module._attempts.clear()


if __name__ == "__main__":
    unittest.main()
