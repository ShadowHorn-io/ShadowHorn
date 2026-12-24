import os
import sys
import unittest
from unittest.mock import MagicMock, patch

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from flask import Flask, jsonify
import auth
import db


class TestMongoPooling(unittest.TestCase):
    def setUp(self):
        db._clients.clear()

    def tearDown(self):
        db._clients.clear()

    @patch("db.MongoClient")
    def test_reuses_client_per_pid_and_uri(self, mock_client_cls):
        mock_client_cls.side_effect = [MagicMock(name="c1"), MagicMock(name="c2")]

        c1a = db.get_mongo_client("mongodb://host-a:27017/")
        c1b = db.get_mongo_client("mongodb://host-a:27017/")
        c2 = db.get_mongo_client("mongodb://host-b:27017/")

        self.assertIs(c1a, c1b)
        self.assertIsNot(c1a, c2)
        self.assertEqual(mock_client_cls.call_count, 2)


class TestAuthHardening(unittest.TestCase):
    def setUp(self):
        auth._cached_jwt_secret = None
        self.env_patch = patch.dict(os.environ, {"JWT_SECRET": "a" * 64})
        self.env_patch.start()

        self.app = Flask(__name__)
        auth.register_auth_routes(self.app)

        @self.app.route("/api/protected", methods=["GET"])
        @auth.require_auth
        def protected():
            return jsonify({"ok": True}), 200

        self.client = self.app.test_client()

    def tearDown(self):
        self.env_patch.stop()
        auth._cached_jwt_secret = None

    def test_password_hashing_and_verification(self):
        hashed = auth.hash_password("S3cur3!Passw0rd")
        self.assertTrue(auth.verify_password("S3cur3!Passw0rd", hashed))
        self.assertFalse(auth.verify_password("wrong", hashed))
        self.assertFalse(auth.verify_password("anything", "malformed-hash"))

    def test_token_roundtrip_and_tamper_rejection(self):
        token = auth.create_token("alice", must_change=False)
        payload = auth.decode_token(token)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["sub"], "alice")
        self.assertFalse(payload["must_change_password"])

        tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
        self.assertIsNone(auth.decode_token(tampered))

    def test_require_auth_blocks_unauthenticated(self):
        resp = self.client.get("/api/protected")
        self.assertEqual(resp.status_code, 401)

    def test_must_change_password_blocks_app_routes_but_allows_verify(self):
        pending_token = auth.create_token("shadowhorn", must_change=True)
        headers = {"Authorization": f"Bearer {pending_token}"}

        resp = self.client.get("/api/protected", headers=headers)
        self.assertEqual(resp.status_code, 403)
        self.assertTrue(resp.get_json()["must_change_password"])

        verify_resp = self.client.get("/api/auth/verify", headers=headers)
        self.assertEqual(verify_resp.status_code, 200)
        self.assertTrue(verify_resp.get_json()["must_change_password"])

    def test_active_token_accesses_protected_route(self):
        token = auth.create_token("shadowhorn", must_change=False)
        resp = self.client.get("/api/protected", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json(), {"ok": True})

    def test_placeholder_jwt_secret_is_not_used(self):
        auth._cached_jwt_secret = None
        fake_coll = MagicMock()
        fake_coll.find_one.return_value = None
        fake_client = {"settings_db": {"app_config": fake_coll}}

        with patch.dict(os.environ, {"JWT_SECRET": "change-me-in-production"}):
            with patch("auth._get_mongo_client", return_value=fake_client):
                secret = auth.get_jwt_secret()

        self.assertNotEqual(secret, "change-me-in-production")
        self.assertEqual(len(secret), 64)
        fake_coll.insert_one.assert_called_once()

    def test_initial_password_honors_env_and_falls_back(self):
        with patch.dict(os.environ, {"SHADOWHORN_INIT_PASSWORD": "UniquePass#2026!"}):
            self.assertEqual(auth.get_initial_password(), "UniquePass#2026!")

        with patch.dict(os.environ, {"SHADOWHORN_INIT_PASSWORD": "   "}):
            self.assertEqual(auth.get_initial_password(), auth.DEFAULT_PASSWORD)

    def test_ensure_default_user_uses_env_password(self):
        fake_coll = MagicMock()
        fake_coll.count_documents.return_value = 0

        with patch.dict(os.environ, {"SHADOWHORN_INIT_PASSWORD": "GenPass!987654"}):
            with patch("auth.get_auth_collection", return_value=fake_coll):
                auth.ensure_default_user()

        fake_coll.insert_one.assert_called_once()
        inserted = fake_coll.insert_one.call_args[0][0]
        self.assertEqual(inserted["username"], auth.DEFAULT_USERNAME)
        self.assertTrue(inserted["must_change_password"])
        self.assertTrue(auth.verify_password("GenPass!987654", inserted["password"]))

    def test_reset_user_password_upserts_and_validates(self):
        fake_coll = MagicMock()
        with patch("auth.get_auth_collection", return_value=fake_coll):
            self.assertTrue(auth.reset_user_password("shadowhorn", "NewPass!123456", must_change=True))

        fake_coll.update_one.assert_called_once()
        query, update = fake_coll.update_one.call_args[0]
        self.assertEqual(query, {"username": "shadowhorn"})
        self.assertTrue(auth.verify_password("NewPass!123456", update["$set"]["password"]))
        self.assertTrue(update["$set"]["must_change_password"])

        with self.assertRaises(ValueError):
            auth.reset_user_password("shadowhorn", "short")


if __name__ == "__main__":
    unittest.main()
