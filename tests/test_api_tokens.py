"""Tokens de API por persona (ADR-0026): creación, validación, rol tope, revocación y que un token no cree tokens.
Se usa la base de pruebas desechable (scripts/run_tests.sh); cada prueba borra los tokens que creó."""
import unittest
from unittest import mock

from fastapi.testclient import TestClient

from core import api_tokens, db_manager

SESSION = "sess-token-not-an-api-token-0000"
SESSION_CLAIMS = {"sub": "u-tester", "preferred_username": "tester-tokens", "groups": ["Centinela Analyst"]}


def _wipe():
    with db_manager.get_db_cursor() as cur:
        cur.execute("DELETE FROM public.api_tokens WHERE owner = 'tester-tokens'")


class TokenCoreTest(unittest.TestCase):
    def setUp(self):
        _wipe()

    tearDown = setUp

    def test_only_the_hash_is_stored_and_the_token_is_shown_once(self):
        out = api_tokens.create(name="reportes", owner="tester-tokens", role="Viewer", created_by="tester-tokens")
        self.assertTrue(out["token"].startswith("cnt_"))
        with db_manager.get_db_cursor() as cur:
            cur.execute("SELECT token_hash, token_prefix FROM public.api_tokens WHERE id::text = %s", (out["id"],))
            h, prefix = cur.fetchone()
        self.assertEqual(h, api_tokens.hash_token(out["token"]))
        self.assertNotIn(out["token"], h)
        self.assertEqual(prefix, out["token"][:8])
        self.assertNotIn("token", api_tokens.list_tokens("tester-tokens")[0])      # the list never carries the secret

    def test_authenticate_accepts_valid_and_rejects_unknown_expired_and_revoked(self):
        out = api_tokens.create(name="a", owner="tester-tokens", role="Analyst", created_by="tester-tokens")
        claims = api_tokens.authenticate(out["token"])
        self.assertEqual((claims["preferred_username"], claims["groups"]), ("tester-tokens", ["Centinela Analyst"]))
        self.assertIsNone(api_tokens.authenticate("cnt_" + "x" * 43))
        self.assertIsNone(api_tokens.authenticate("not-a-token"))
        with db_manager.get_db_cursor() as cur:
            cur.execute("UPDATE public.api_tokens SET created_at = now() - interval '2 days', expires_at = now() - interval '1 day' WHERE id::text = %s", (out["id"],))
        self.assertIsNone(api_tokens.authenticate(out["token"]), "un token vencido no vale")
        fresh = api_tokens.create(name="b", owner="tester-tokens", role="Viewer", created_by="tester-tokens")
        self.assertIsNotNone(api_tokens.authenticate(fresh["token"]))
        api_tokens.revoke(fresh["id"], by="tester-tokens", owner="tester-tokens")
        self.assertIsNone(api_tokens.authenticate(fresh["token"]), "revocar surte efecto de inmediato")

    def test_revoke_is_limited_to_the_owner_unless_admin(self):
        out = api_tokens.create(name="c", owner="tester-tokens", role="Viewer", created_by="tester-tokens")
        self.assertIsNone(api_tokens.revoke(out["id"], by="otra-persona", owner="otra-persona"))
        self.assertIsNotNone(api_tokens.revoke(out["id"], by="admin", owner=None))

    def test_validity_and_count_limits(self):
        with self.assertRaises(ValueError):
            api_tokens.create(name="x", owner="tester-tokens", role="Viewer", created_by="t", days=api_tokens.MAX_DAYS + 1)
        for i in range(api_tokens.MAX_ACTIVE_PER_OWNER):
            api_tokens.create(name=f"t{i}", owner="tester-tokens", role="Viewer", created_by="t")
        with self.assertRaises(ValueError):
            api_tokens.create(name="uno-mas", owner="tester-tokens", role="Viewer", created_by="t")


class TokenApiTest(unittest.TestCase):
    """Through the real middleware in enforce mode: roles, no self-replication."""

    def setUp(self):
        _wipe()
        self._env = mock.patch.dict("os.environ", {"API_AUTH_MODE": "enforce", "API_ROLE_MODE": "enforce", "API_SERVICE_TOKEN": "s" * 40})
        self._env.start()
        self._verify = mock.patch("core.auth.verify_token", side_effect=lambda t: SESSION_CLAIMS if t == SESSION else None)
        self._verify.start()
        from main import app
        self.c = TestClient(app)

    def tearDown(self):
        self._verify.stop()
        self._env.stop()
        _wipe()

    def _h(self, token):
        return {"Authorization": f"Bearer {token}"}

    def test_a_session_creates_a_token_that_then_authenticates(self):
        r = self.c.post("/api/api-tokens", json={"name": "ci", "role": "Viewer"}, headers=self._h(SESSION))
        self.assertEqual(r.status_code, 200, r.text)
        token = r.json()["token"]
        ok = self.c.get("/api/access-scopes/me", headers=self._h(token))
        self.assertEqual(ok.status_code, 200)

    def test_the_role_cannot_exceed_the_owners(self):
        r = self.c.post("/api/api-tokens", json={"name": "x", "role": "Admin"}, headers=self._h(SESSION))
        self.assertEqual(r.status_code, 403)

    def test_a_token_acts_with_its_own_role_not_more(self):
        token = self.c.post("/api/api-tokens", json={"name": "ro", "role": "Viewer"}, headers=self._h(SESSION)).json()["token"]
        denied = self.c.post("/api/remediation/approve/anything", headers=self._h(token))      # Analyst action
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json()["your_role"], "Viewer")

    def test_a_token_cannot_create_or_revoke_tokens(self):
        token = self.c.post("/api/api-tokens", json={"name": "x", "role": "Viewer"}, headers=self._h(SESSION)).json()["token"]
        self.assertEqual(self.c.post("/api/api-tokens", json={"name": "hijo"}, headers=self._h(token)).status_code, 403)
        self.assertEqual(self.c.get("/api/api-tokens", headers=self._h(token)).status_code, 403)
        self.assertEqual(self.c.post("/api/api-tokens", json={"name": "hijo"}, headers=self._h("s" * 40)).status_code, 403, "ni el token de servicio")

    def test_revoking_through_the_api_stops_the_token(self):
        made = self.c.post("/api/api-tokens", json={"name": "x", "role": "Viewer"}, headers=self._h(SESSION)).json()
        self.assertEqual(self.c.delete(f"/api/api-tokens/{made['id']}", headers=self._h(SESSION)).status_code, 200)
        self.assertEqual(self.c.get("/api/access-scopes/me", headers=self._h(made["token"])).status_code, 401)

    def test_a_forged_token_is_rejected(self):
        self.assertEqual(self.c.get("/api/access-scopes/me", headers=self._h("cnt_" + "z" * 43)).status_code, 401)
