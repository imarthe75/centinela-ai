"""Authentik configuration auditor (idp-config): pure evaluation, Authentik durations, paginated read-only API reading against a local
fake server (the real Authentik API was not reachable with a token when this was written: field names follow the Authentik API v3 schema),
asset matching, and the no-token no-op."""
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, urlparse

from auditors import auditor_idp_config as idp

POL = {"absolute_h": 24.0, "min_with_mfa": 8, "min_single_factor": 15}
GOOD = {
    "password_policies": [{"name": "contrasenas", "length_min": 15, "check_have_i_been_pwned": True, "amount_uppercase": 0}],
    "reputation_policies": [{"name": "reputacion", "threshold": -5}],
    "validate_stages": [{"pk": "s1", "name": "mfa", "device_classes": ["webauthn", "totp"]}],
    "login_stages": [{"name": "login", "session_duration": "hours=12"}],
    "oauth2_providers": [{"name": "portal", "access_token_validity": "minutes=5", "refresh_token_validity": "hours=12"}],
    "auth_flows": [{"pk": "f1", "slug": "ciudadanos-login"}],
}
GOOD_BINDINGS = {"f1": [{"stage": "s0"}, {"stage": "s1"}]}


def ids(findings):
    return sorted(f["cve_id"] for f in findings)


class TestDurations(unittest.TestCase):
    def test_authentik_timedelta_strings(self):
        self.assertEqual(idp.duration_minutes("hours=1;minutes=30"), 90)
        self.assertEqual(idp.duration_minutes("days=30"), 43200)
        self.assertEqual(idp.duration_minutes("seconds=0"), 0)
        self.assertIsNone(idp.duration_minutes("1h"))
        self.assertIsNone(idp.duration_minutes(None))


class TestEvaluate(unittest.TestCase):
    def test_policy_compliant_configuration_has_no_finding(self):
        self.assertEqual(idp.evaluate(GOOD, GOOD_BINDINGS, POL), [])

    def test_weak_configuration(self):
        data = {
            "password_policies": [{"name": "debil", "length_min": 6, "check_have_i_been_pwned": False, "amount_digits": 1},
                                  {"name": "media", "length_min": 10, "check_have_i_been_pwned": True}],
            "reputation_policies": [],
            "validate_stages": [{"pk": "s1", "name": "sms", "device_classes": ["sms"]}],
            "login_stages": [{"name": "eterna", "session_duration": "seconds=0"}, {"name": "larga", "session_duration": "days=2"}],
            "oauth2_providers": [{"name": "portal", "access_token_validity": "hours=8", "refresh_token_validity": "days=30"}],
            "auth_flows": [{"pk": "f1", "slug": "personal-login"}],
        }
        found = ids(idp.evaluate(data, {"f1": [{"stage": "otra"}]}, POL))
        self.assertEqual(found, sorted([
            "IDP-PASSWORD-TOO-SHORT", "IDP-PASSWORD-NO-BREACH-CHECK", "IDP-PASSWORD-COMPOSITION-RULES", "IDP-PASSWORD-SHORT-WITHOUT-MFA",
            "IDP-NO-BRUTE-FORCE-PROTECTION", "IDP-NO-PHISHING-RESISTANT-MFA", "IDP-MFA-SMS-ONLY", "IDP-FLOW-WITHOUT-MFA",
            "IDP-SESSION-TOO-LONG", "IDP-SESSION-TOO-LONG", "IDP-ACCESS-TOKEN-LONG-LIVED", "IDP-REFRESH-TOKEN-LONG-LIVED"]))

    def test_nothing_configured(self):
        data = dict(GOOD, password_policies=[], validate_stages=[])
        self.assertEqual(ids(idp.evaluate(data, GOOD_BINDINGS, POL)), ["IDP-NO-MFA-STAGE", "IDP-NO-PASSWORD-POLICY"])

    def test_unreadable_lists_are_not_evaluated(self):
        data = {k: None for k in GOOD}
        self.assertEqual(idp.evaluate(data, None, POL), [])
        mark = idp.marker(data, bindings_ok=False)
        self.assertEqual(mark["cve_id"], "IDP-CONFIG-AUDIT")
        self.assertIn("NO EVALUADO", mark["description"])
        self.assertIn("flow_bindings", mark["description"])

    def test_flow_whose_bindings_were_not_read_is_skipped(self):
        self.assertEqual(idp.evaluate(GOOD, {}, POL), [])


class FakeAuthentik(BaseHTTPRequestHandler):
    TOKEN = "token-de-prueba"
    pages = {"/api/v3/policies/password/": [[{"name": "p1", "length_min": 15, "check_have_i_been_pwned": True}],
                                             [{"name": "p2", "length_min": 4, "check_have_i_been_pwned": True}]]}

    def do_GET(self):
        url = urlparse(self.path)
        if self.headers.get("Authorization") != f"Bearer {self.TOKEN}":
            return self._send(403, {"detail": "sin permiso"})
        if url.path == "/api/v3/providers/oauth2/":
            return self._send(403, {"detail": "sin permiso"})          # this list is not readable by the token
        q = parse_qs(url.query)
        page = int(q.get("page", ["1"])[0])
        if url.path == "/api/v3/flows/instances/":
            return self._send(200, {"pagination": {"next": 0}, "results": [{"pk": "f1", "slug": "login"}]})
        if url.path == "/api/v3/flows/bindings/":
            return self._send(200, {"pagination": {"next": 0}, "results": [{"stage": "s1"}]})
        pages = self.pages.get(url.path, [[]])
        nxt = page + 1 if page < len(pages) else 0
        return self._send(200, {"pagination": {"next": nxt}, "results": pages[page - 1]})

    def do_POST(self):                                                 # the auditor must never write
        self._send(405, {})

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class TestReadConfig(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeAuthentik)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_reads_every_page_and_marks_unreadable_lists(self):
        data, bindings, ok = idp.read_config(self.base, FakeAuthentik.TOKEN)
        self.assertEqual([p["name"] for p in data["password_policies"]], ["p1", "p2"])
        self.assertIsNone(data["oauth2_providers"])
        self.assertTrue(ok)
        self.assertEqual(bindings, {"f1": [{"stage": "s1"}]})
        found = ids(idp.evaluate(data, bindings, POL))
        self.assertIn("IDP-PASSWORD-TOO-SHORT", found)
        self.assertNotIn("IDP-ACCESS-TOKEN-LONG-LIVED", found)
        self.assertIn("oauth2_providers", idp.marker(data, ok)["description"])

    def test_wrong_token_reads_nothing(self):
        data, bindings, ok = idp.read_config(self.base, "otro")
        self.assertTrue(all(v is None for v in data.values()))
        self.assertIsNone(bindings)
        self.assertFalse(ok)


class TestTls(unittest.TestCase):
    def test_ca_bundle_first_then_verify_by_default(self):
        with mock.patch.dict(os.environ, {"AUTH_CA_BUNDLE": "/app/keys/ca.pem", "AUTHENTIK_VERIFY_TLS": "false"}):
            self.assertEqual(idp.tls_verify(), "/app/keys/ca.pem")
        with mock.patch.dict(os.environ, {"AUTH_CA_BUNDLE": "", "AUTHENTIK_VERIFY_TLS": ""}):
            self.assertTrue(idp.tls_verify())
        with mock.patch.dict(os.environ, {"AUTH_CA_BUNDLE": "", "AUTHENTIK_VERIFY_TLS": "false"}):
            self.assertFalse(idp.tls_verify())


class TestRun(unittest.TestCase):
    def test_without_token_nothing_is_resolved_or_requested(self):
        with mock.patch.dict(os.environ, {"AUTHENTIK_API_TOKEN": "", "AUTHENTIK_URL": "https://auth.example.test"}), \
                mock.patch.object(idp, "read_config") as rc, mock.patch.object(idp, "_ips") as ips:
            self.assertEqual(idp.run("a1", "192.0.2.3", "idp"), [])
            rc.assert_not_called()
            ips.assert_not_called()

    def test_asset_matching(self):
        env = {"AUTHENTIK_API_URL": "https://auth.example.test", "AUTHENTIK_AUDIT_ASSET": ""}
        with mock.patch.dict(os.environ, env), mock.patch.object(idp, "_ips", side_effect=lambda h: {"192.0.2.3"} if h else set()):
            self.assertTrue(idp.is_idp_asset("192.0.2.3"))
            self.assertTrue(idp.is_idp_asset("https://auth.example.test/if/flow/"))
        with mock.patch.dict(os.environ, env), mock.patch.object(idp, "_ips", side_effect=lambda h: {"192.0.2.3"} if "auth" in h else {"192.0.2.5"}):
            self.assertFalse(idp.is_idp_asset("192.0.2.5"))
        with mock.patch.dict(os.environ, dict(env, AUTHENTIK_AUDIT_ASSET="servidor_idp")):
            self.assertTrue(idp.is_idp_asset("192.0.2.3", "servidor_idp"))
            self.assertFalse(idp.is_idp_asset("192.0.2.3", "otro"))

    def test_with_token_on_the_idp_asset_it_audits_and_persists(self):
        env = {"AUTHENTIK_API_TOKEN": "t", "AUTHENTIK_API_URL": "https://auth.example.test", "AUTHENTIK_AUDIT_ASSET": "idp"}
        data = dict(GOOD, reputation_policies=[])
        with mock.patch.dict(os.environ, env), mock.patch.object(idp, "read_config", return_value=(data, GOOD_BINDINGS, True)), \
                mock.patch.object(idp, "_persist") as persist:
            found = idp.run("a1", "192.0.2.3", "idp")
        self.assertEqual(ids(found), ["IDP-NO-BRUTE-FORCE-PROTECTION"])
        args, kwargs = persist.call_args
        self.assertEqual(args[0], "a1")
        self.assertTrue(kwargs["complete"])


if __name__ == "__main__":
    unittest.main()
