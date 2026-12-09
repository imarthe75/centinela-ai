"""Pruebas de Finding Groups cross-engine y endpoint GET /api/findings/groups (ADR-0027)."""
import contextlib
import unittest
from unittest import mock

from core import access_scope as sc
from core import auth, db_manager
from core.finding_groups import canonical_family, canonical_group_key, group_findings


def test_cross_engine_secrets_and_sqli_collapse():
    findings = [
        {
            "id": "f1", "asset_id": "a1", "asset_name": "repo/app",
            "cve_id": "HARDCODED-SECRET", "severity": "HIGH", "scan_engine": "sast-native",
            "url_path": "src/auth.py:42", "is_cisa_kev": False, "epss_score": 0.0,
        },
        {
            "id": "f2", "asset_id": "a1", "asset_name": "repo/app",
            "cve_id": "CONFIG-JWT-SECRET-LITERAL", "severity": "CRITICAL", "scan_engine": "semgrep",
            "url_path": "./src/auth.py:43", "is_cisa_kev": False, "epss_score": 0.0,
        },
        {
            "id": "f3", "asset_id": "a1", "asset_name": "repo/app",
            "cve_id": "TRUFFLEHOG-GENERIC-API-KEY", "severity": "HIGH", "scan_engine": "trufflehog",
            "url_path": "src/auth.py:41", "is_cisa_kev": False, "epss_score": 0.0,
        },
        {
            "id": "f4", "asset_id": "a1", "asset_name": "repo/app",
            "cve_id": "SONAR-python-S2068", "severity": "MEDIUM", "scan_engine": "sonarqube",
            "url_path": "src/auth.py:42", "is_cisa_kev": False, "epss_score": 0.0,
        },
        {
            "id": "f5", "asset_id": "a1", "asset_name": "repo/app",
            "cve_id": "SCA-CVE-2024-29041", "severity": "HIGH", "scan_engine": "sca-native",
            "url_path": "package.json:1", "is_cisa_kev": True, "epss_score": 0.85,
        },
        {
            "id": "f6", "asset_id": "a1", "asset_name": "repo/app",
            "cve_id": "CVE-2024-29041", "severity": "HIGH", "scan_engine": "nuclei",
            "url_path": "package.json:1", "is_cisa_kev": True, "epss_score": 0.85,
        },
    ]

    assert canonical_family("SONAR-python-S2068", "sonarqube") == "SECRETS"
    assert canonical_family("SCA-CVE-2024-29041", "sca-native") == "CVE-2024-29041"
    assert canonical_group_key(findings[0]) == canonical_group_key(findings[1]) == canonical_group_key(findings[2])

    groups = group_findings(findings)
    assert len(groups) == 2

    cve_group = groups[0]
    assert cve_group["family"] == "CVE-2024-29041"
    assert cve_group["ssvc_decision"] == "ACT"
    assert cve_group["duplicate_count"] == 2
    assert set(cve_group["engines"]) == {"sca-native", "nuclei"}

    sec_group = groups[1]
    assert sec_group["family"] == "SECRETS"
    assert sec_group["duplicate_count"] == 4
    assert sec_group["primary_finding_id"] == "f2"
    assert sec_group["effective_severity"] == "CRITICAL"
    assert set(sec_group["engines"]) == {"sast-native", "semgrep", "trufflehog", "sonarqube"}


class TestFindingGroupsApi(unittest.TestCase):
    def setUp(self):
        self._stack = contextlib.ExitStack()
        self.conn = self._stack.enter_context(db_manager.get_db_connection())

        @contextlib.contextmanager
        def shared_cursor(cursor_factory=None):
            cur = self.conn.cursor(cursor_factory=cursor_factory)
            try:
                yield cur
            finally:
                cur.close()

        self._stack.enter_context(mock.patch.object(db_manager, "get_db_cursor", shared_cursor))
        self._stack.enter_context(mock.patch.dict("os.environ", {"API_AUTH_MODE": "enforce", "ACCESS_SCOPE_DEFAULT": "all"}))
        claims = {"sub": "u-fg", "preferred_username": "fg_tester", "groups": ["Centinela Viewer"]}
        self._stack.enter_context(mock.patch.object(auth, "verify_token", lambda t: claims))
        sc.invalidate()
        cur = self.conn.cursor()

        cur.execute("INSERT INTO infra_inventory (asset_name, asset_type, endpoint, criticality) VALUES ('GitLab2/fg/allowed@main', 'GitLab-Repo', 't', 'HIGH') RETURNING id")
        allowed_id = cur.fetchone()[0]
        cur.execute("INSERT INTO infra_inventory (asset_name, asset_type, endpoint, criticality) VALUES ('GitLab2/fg/secret@main', 'GitLab-Repo', 't', 'HIGH') RETURNING id")
        denied_id = cur.fetchone()[0]

        cur.execute(
            """INSERT INTO vulnerability_log (asset_id, cve_id, severity, description, status, scan_engine, url_path, finding_category)
               VALUES (%s, 'HARDCODED-SECRET', 'HIGH', 'd1', 'OPEN', 'sast-native', 'app.py:12', 'VULNERABILITY'),
                      (%s, 'CONFIG-SECRET-LITERAL', 'HIGH', 'd2', 'OPEN', 'semgrep', 'app.py:13', 'VULNERABILITY'),
                      (%s, 'HARDCODED-SECRET', 'CRITICAL', 'd3', 'OPEN', 'sast-native', 'secret.py:5', 'VULNERABILITY')""",
            (allowed_id, allowed_id, denied_id),
        )
        cur.execute("INSERT INTO access_scopes (subject_type, subject, asset_prefix) VALUES ('user', 'fg_tester', 'GitLab2/fg/allowed')")

        from fastapi.testclient import TestClient
        from main import app
        self.c = TestClient(app)
        self.h = {"Authorization": "Bearer " + "f" * 40}

    def tearDown(self):
        sc.invalidate()
        self.conn.rollback()
        self._stack.close()

    def test_groups_endpoint_respects_scope_and_collapses_duplicates(self):
        r = self.c.get("/api/findings/groups", headers=self.h)
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(data["total_findings"], 2)
        self.assertEqual(data["total_groups"], 1)
        self.assertEqual(data["collapsed_duplicates"], 1)
        self.assertEqual(data["groups"][0]["asset_name"], "GitLab2/fg/allowed@main")

        r_forbidden = self.c.get("/api/findings/groups?asset=GitLab2/fg/secret@main", headers=self.h)
        self.assertEqual(r_forbidden.status_code, 403)


class TestFindingGroupsHonestTotals(TestFindingGroupsApi):
    """Regresión 2026-12-08: el endpoint cortaba en 5000 filas y respondía ese corte como total."""

    def _add_findings(self, n):
        cur = self.conn.cursor()
        cur.execute("SELECT id FROM infra_inventory WHERE asset_name = 'GitLab2/fg/allowed@main'")
        aid = cur.fetchone()[0]
        for i in range(n):
            cur.execute("""INSERT INTO vulnerability_log (asset_id, cve_id, severity, description, status, scan_engine, url_path, finding_category)
                           VALUES (%s, 'SQL-INJECTION', 'HIGH', 'd', 'OPEN', 'sast-native', %s, 'VULNERABILITY')""", (aid, f"mod{i}/q.py:10"))

    def test_output_is_paginated_but_totals_cover_every_open_finding(self):
        self._add_findings(7)
        data = self.c.get("/api/findings/groups?limit=2&offset=1", headers=self.h).json()
        self.assertEqual(data["total_findings"], 9)          # 2 de setUp + 7, todos analizados
        self.assertEqual(data["total_groups"], 8)            # 1 grupo de secretos + 7 de SQLi en archivos distintos
        self.assertEqual(len(data["groups"]), 2)
        self.assertEqual((data["limit"], data["offset"]), (2, 1))
        self.assertFalse(data["truncated"])

    def test_safety_ceiling_is_declared_not_hidden(self):
        from api.routers import findings as findings_router
        self._add_findings(5)
        with mock.patch.object(findings_router, "GROUPS_MAX_ANALYZED", 3):
            data = self.c.get("/api/findings/groups", headers=self.h).json()
        self.assertTrue(data["truncated"])
        self.assertEqual(data["total_findings"], 3)

    def test_internal_error_is_logged_and_not_leaked(self):
        with mock.patch("core.finding_groups.group_findings", side_effect=RuntimeError("SELECT password FROM secret_table")), \
             self.assertLogs("centinela.api", level="ERROR") as logs:
            r = self.c.get("/api/findings/groups", headers=self.h)
        self.assertEqual(r.status_code, 500)
        self.assertNotIn("secret_table", r.text)
        self.assertIn("referencia", r.json()["detail"])
        self.assertTrue(any("secret_table" in line for line in logs.output))      # el detalle real queda en el log

    def test_remediation_queue_does_not_invent_epss_or_reachability(self):
        """Regresión 2026-12-08: COALESCE(epss_score, 0.15) y alcanzabilidad 'REACHABLE' por omisión alimentaban SSVC."""
        cur = self.conn.cursor()
        cur.execute("SELECT id FROM infra_inventory WHERE asset_name = 'GitLab2/fg/allowed@main'")
        aid = cur.fetchone()[0]
        cur.execute("""INSERT INTO vulnerability_log (asset_id, cve_id, severity, description, status, scan_engine, url_path, finding_category,
                                                       epss_score, reachability_status)
                       VALUES (%s, 'CVE-2099-4242', 'CRITICAL', 'd', 'OPEN', 'sca-native', 'pom.xml:1', 'VULNERABILITY', NULL, NULL)""", (aid,))
        r = self.c.get("/api/remediation", params={"asset": "GitLab2/fg/allowed@main", "status_scope": "all"}, headers=self.h)
        self.assertEqual(r.status_code, 200, r.text)
        row = [x for x in r.json() if x["cve_id"] == "CVE-2099-4242"][0]
        self.assertIsNone(row["epss_score"])
        self.assertEqual(row["reachability_status"], "UNKNOWN")
        self.assertIn("EPSS sin dato", row["ssvc_rationale"])
        self.assertIn("explotación=none", row["ssvc_rationale"])

    def test_remediation_queue_declares_real_total_and_filters_server_side(self):
        """Regresión 2026-12-08: /api/remediation cortaba en 5000 filas sin avisar y la vista filtraba solo esa página."""
        self._add_findings(6)                                 # 6 × SQL-INJECTION HIGH en archivos distintos
        cur = self.conn.cursor()
        cur.execute("SELECT id FROM infra_inventory WHERE asset_name = 'GitLab2/fg/allowed@main'")
        aid = cur.fetchone()[0]
        cur.execute("""INSERT INTO vulnerability_log (asset_id, cve_id, severity, description, status, scan_engine, url_path, finding_category)
                       VALUES (%s, 'CVE-2099-7777', 'CRITICAL', 'd', 'AI_FAILED', 'nuclei', 'x:1', 'VULNERABILITY')""", (aid,))
        q = {"asset": "GitLab2/fg/allowed@main", "status_scope": "all"}
        r = self.c.get("/api/remediation", params=dict(q, limit=3), headers=self.h)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(r.json()), 3)
        self.assertEqual(r.headers["x-total-count"], "9")     # 2 de setUp + 6 + 1
        self.assertEqual(r.headers["x-truncated"], "true")
        last = self.c.get("/api/remediation", params=dict(q, limit=3, offset=6), headers=self.h)
        self.assertEqual((len(last.json()), last.headers["x-truncated"]), (3, "false"))

        crit = self.c.get("/api/remediation", params=dict(q, severity="CRITICAL"), headers=self.h)
        self.assertEqual([x["cve_id"] for x in crit.json()], ["CVE-2099-7777"])
        failed = self.c.get("/api/remediation", params=dict(q, soar_status="AI_FAILED"), headers=self.h)
        self.assertEqual(failed.headers["x-total-count"], "1")
        found = self.c.get("/api/remediation", params=dict(q, search="sql-inj"), headers=self.h)
        self.assertEqual(found.headers["x-total-count"], "6")
        literal = self.c.get("/api/remediation", params=dict(q, search="%"), headers=self.h)
        self.assertEqual(literal.headers["x-total-count"], "0")          # el comodín se escapa: busca un «%» literal
        code = self.c.get("/api/remediation", params=dict(q, asset_category="INFRA"), headers=self.h)
        self.assertEqual(code.headers["x-total-count"], "0")             # el activo es un repositorio (CODE)
        self.assertEqual(self.c.get("/api/remediation", params=dict(q, limit=5001), headers=self.h).status_code, 422)


def test_unknown_epss_is_never_invented():
    base = {"asset_id": "a1", "cve_id": "CVE-2024-1111", "severity": "CRITICAL", "scan_engine": "sca-native", "url_path": "pom.xml:1"}
    groups = group_findings([dict(base, id="x1", epss_score=None), dict(base, id="x2", epss_score=None)])
    assert groups[0]["max_epss_score"] is None
    assert "EPSS sin dato" in groups[0]["ssvc_rationale"]
    known = group_findings([dict(base, id="x1", epss_score=None), dict(base, id="x2", epss_score=0.3)])
    assert known[0]["max_epss_score"] == 0.3
