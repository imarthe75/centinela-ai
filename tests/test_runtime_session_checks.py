"""Session-management checks of the runtime-session audit (ASVS 5.0 V7): the worker's pure helpers (cookies, JWTs) and the findings built
from its `session` block. The browser part (login, logout click, replay) runs only in the Dockerfile.a11y container and is not exercised here."""
import base64
import json
import unittest

from auditors import auditor_runtime_session as rs
from auditors import runtime_session_worker as w


def jwt(header, payload):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc(header)}.{enc(payload)}.firma"


def cookie(name, value, **kw):
    return {"name": name, "value": value, "domain": "app.example.test", "path": "/", "secure": True, "httpOnly": True, "sameSite": "Lax", **kw}


class TestWorkerHelpers(unittest.TestCase):
    def test_fixation_only_for_session_cookies_that_keep_their_value(self):
        before = [cookie("JSESSIONID", "A1"), cookie("tema", "oscuro"), cookie("connect.sid", "S1")]
        after = [cookie("JSESSIONID", "A1"), cookie("tema", "oscuro"), cookie("connect.sid", "S2")]
        self.assertEqual(w.fixation(before, after), ["JSESSIONID"])

    def test_a_cookie_created_at_login_is_not_fixation(self):
        self.assertEqual(w.fixation([], [cookie("SESSION", "nuevo")]), [])

    def test_cookie_flags(self):
        cookies = [cookie("SESSION", "x", secure=False), cookie("sid", "y", httpOnly=False, sameSite="None"), cookie("ok_session", "z"),
                   cookie("tema", "t", secure=False, httpOnly=False)]
        issues = {c["name"]: c["issues"] for c in w.cookie_flag_issues(cookies, https=True)}
        self.assertEqual(issues, {"SESSION": ["sin Secure"], "sid": ["sin HttpOnly", "SameSite=None"]})
        self.assertNotIn("SESSION", {c["name"] for c in w.cookie_flag_issues(cookies, https=False)})   # Secure only matters over https

    def test_token_summary_reads_lifetime_and_alg_without_returning_the_token(self):
        t = jwt({"alg": "RS256"}, {"iat": 1000, "exp": 1000 + 300})
        summary = w.token_summary([t, t, "no-es-un-jwt"])
        self.assertEqual(len(summary), 1)
        self.assertEqual(summary[0]["lifetime_s"], 300)
        self.assertEqual(summary[0]["alg"], "RS256")
        self.assertNotIn(t, json.dumps(summary))


class TestReplayCandidate(unittest.TestCase):
    """The GET replayed after logout/idle: the app's own host, or its API on another host when it carried the bearer token."""

    class _Anon:
        def __init__(self, statuses):
            self.statuses = statuses

        def get(self, url, **_):
            return type("R", (), {"status": self.statuses[url]})()

        def dispose(self):
            pass

    def _pick(self, gets, statuses, page_url="https://fe-app.example.test/inicio"):
        anon = self._Anon(statuses)
        p = type("P", (), {"request": type("Q", (), {"new_context": staticmethod(lambda **_: anon)})()})()
        page = type("Page", (), {"url": page_url})()
        return w.pick_candidate(p, page, gets)

    def test_spa_api_on_another_host_is_used_when_it_carried_the_bearer(self):
        api = "https://be-app.example.test/api/perfil"
        got = self._pick([{"url": api, "authorization": "Bearer eyJabc"}], {api: 401})
        self.assertEqual(got["url"], api)

    def test_third_party_without_token_is_never_replayed(self):
        cdn = "https://cdn.other.test/config.json"
        self.assertIsNone(self._pick([{"url": cdn, "authorization": ""}], {cdn: 401}))

    def test_a_get_that_answers_anonymously_is_not_a_candidate(self):
        api = "https://be-app.example.test/api/catalogo"
        self.assertIsNone(self._pick([{"url": api, "authorization": "Bearer eyJabc"}], {api: 200}))


class TestSessionFindings(unittest.TestCase):
    def ids(self, session):
        res = {"login_ok": True, "console": [], "pii": [], "responses": [], "storage": [], "errors": [], "session": session}
        return [f["cve_id"] for f in rs.findings_from_result(res, "Ciudadano", "user", "https://app.example.test/login")]

    def test_clean_session_gives_no_finding(self):
        ses = {"fixation": [], "cookie_issues": [], "tokens": [{"alg": "RS256", "lifetime_s": 300, "has_exp": True, "sample": "eyJhbG***"}],
               "logout": {"tested": True, "url": "https://app.example.test/api/perfil", "status_after_logout": 401, "invalidated": True}}
        self.assertEqual(self.ids(ses), [])

    def test_every_session_finding(self):
        ses = {"fixation": ["JSESSIONID"], "cookie_issues": [{"name": "SESSION", "domain": "app", "issues": ["sin HttpOnly"]}],
               "tokens": [{"alg": "none", "lifetime_s": 8 * 3600, "has_exp": True, "sample": "eyJhbG***"},
                          {"alg": "RS256", "lifetime_s": None, "has_exp": False, "sample": "eyJxyz***"}],
               "logout": {"tested": True, "url": "https://app.example.test/api/perfil/77", "status_after_logout": 200, "invalidated": False}}
        ids = self.ids(ses)
        for rid in ("RUNTIME-SESSION-FIXATION", "RUNTIME-COOKIE-FLAGS", "RUNTIME-JWT-UNSIGNED", "RUNTIME-LOGOUT-NOT-INVALIDATING"):
            self.assertIn(rid, ids)
        self.assertEqual(ids.count("RUNTIME-TOKEN-LONG-LIVED"), 2)          # 8 h > 60 min, and one without exp
        res = {"login_ok": True, "session": ses}
        logout = [f for f in rs.findings_from_result(res, "Ciudadano", "user", "https://app.example.test/login")
                  if f["cve_id"] == "RUNTIME-LOGOUT-NOT-INVALIDATING"][0]
        self.assertEqual(logout["url_path"], "/api/perfil/{id}")
        self.assertEqual(logout["severity"], "HIGH")

    def test_logout_not_exercised_says_why(self):
        ses = {"logout": {"tested": False, "why": "no se encontró el control para cerrar sesión"}}
        found = rs.session_findings(ses, "Ciudadano", "https://app.example.test/login", "")
        self.assertEqual([f["cve_id"] for f in found], ["RUNTIME-LOGOUT-NOT-EXERCISED"])
        self.assertIn("no se encontró el control", found[0]["description"])

    def test_old_worker_output_without_session_block_still_works(self):
        self.assertEqual(self.ids(None), [])


if __name__ == "__main__":
    unittest.main()


class IdleProbeTests(unittest.TestCase):
    """Idle-timeout probe (opt-in): its own engine, a finding only when the session survived the wait, and no reconcile when it did not run."""

    def test_idle_finding_only_when_session_survived(self):
        alive = {"tested": True, "minutes": 35, "url": "https://app.example.test/api/perfil/77", "status_after_idle": 200, "expired": False}
        f = rs.idle_findings(alive, "Ciudadano", "https://app.example.test/login")
        self.assertEqual([x["cve_id"] for x in f], ["RUNTIME-SESSION-IDLE-NOT-ENFORCED"])
        self.assertEqual(f[0]["url_path"], "/api/perfil/{id}")
        self.assertIn("35 minutos", f[0]["description"])
        self.assertEqual(rs.idle_findings({**alive, "expired": True}, "Ciudadano", ""), [])
        self.assertEqual(rs.idle_findings({"tested": False, "why": "x"}, "Ciudadano", ""), [])

    def test_probe_uses_its_own_engine_and_blocks_reconcile_when_not_run(self):
        from unittest import mock
        calls = []
        with mock.patch.object(rs, "run_worker", return_value={"session": {"idle": {"tested": False, "why": "sin candidato"}}}) as rw, \
             mock.patch.object(rs, "_persist", side_effect=lambda f, a, o, engine: calls.append((f, o.may_reconcile(), engine))), \
             mock.patch.object(rs, "IDLE_PROBE_MINUTES", 35.0):
            out = rs.idle_probe("app", "asset-1", {"login_url": "https://app.example.test/login"}, "Ciudadano", "https://app.example.test/login")
        self.assertEqual(out, [])
        self.assertEqual(rw.call_args.args[0]["idle_minutes"], 35.0)
        self.assertGreaterEqual(rw.call_args.kwargs["timeout"], 35 * 60)
        self.assertEqual(calls, [([], False, rs.ENGINE_IDLE)])
