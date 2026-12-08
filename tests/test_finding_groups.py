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
