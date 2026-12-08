"""Pruebas del monitor continuo de SBOMs CycloneDX (core/sbom_monitor.py + API, ADR-0027)."""
import contextlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import access_scope as sc
from core import auth, db_manager, sbom_monitor


def _sample_cdx(asset_name: str, components: list) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "timestamp": "2026-12-07T10:00:00Z",
            "properties": [{"name": "centinela:asset", "value": asset_name}],
        },
        "components": components,
    }


def test_parse_purl_ecosystems():
    assert sbom_monitor.parse_purl("pkg:pypi/requests@2.31.0") == ("PyPI", "requests", "2.31.0")
    assert sbom_monitor.parse_purl("pkg:npm/%40angular/core@18.2.0") == ("npm", "@angular/core", "18.2.0")
    assert sbom_monitor.parse_purl("pkg:maven/org.springframework.boot/spring-boot-starter@3.3.0") == (
        "Maven", "org.springframework.boot:spring-boot-starter", "3.3.0"
    )
    assert sbom_monitor.parse_purl("pkg:golang/github.com/gin-gonic/gin@1.10.0") == ("Go", "github.com/gin-gonic/gin", "1.10.0")
    assert sbom_monitor.parse_purl("invalid-purl") is None


def test_monitor_sboms_offline_and_online():
    with tempfile.TemporaryDirectory() as tmp:
        p1 = Path(tmp) / "app1.cdx.json"
        p1.write_text(json.dumps(_sample_cdx("GitLab2/org/app1", [
            {
                "name": "requests",
                "version": "2.25.0",
                "purl": "pkg:pypi/requests@2.25.0",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            {
                "name": "gpl-helper",
                "version": "1.0.0",
                "purl": "pkg:pypi/gpl-helper@1.0.0",
                "licenses": [{"license": {"id": "GPL-3.0-only"}}],
            },
        ])), encoding="utf-8")

        offline = sbom_monitor.monitor_sboms(sbom_dir=tmp, online=False)
        assert offline["mode"] == "offline_policy"
        assert offline["assets_scanned"] == 1
        assert offline["assets_with_license_violations"] == 1
        assert offline["assets"][0]["license_violations"][0]["rule_id"] == "SCA-LICENSE-STRONG-COPYLEFT"

        with mock.patch("auditors.auditor_sca_dependencies.query_osv_batch") as mock_osv, \
             mock.patch("core.threat_intel.get_cisa_kev_set", return_value={"CVE-2023-32681"}), \
             mock.patch("core.threat_intel.get_epss_scores", return_value={"CVE-2023-32681": 0.42}):
            mock_osv.return_value = {
                ("requests", "2.25.0"): [
                    {"cve": "CVE-2023-32681", "severity": "HIGH", "fixed_version": "2.31.0", "desc": "leak"}
                ]
            }
            online = sbom_monitor.monitor_sboms(sbom_dir=tmp, online=True)

        assert online["mode"] == "online_osv"
        assert online["osv_status"] == "ok"
        assert online["assets_with_vulnerabilities"] == 1
        vuln = online["assets"][0]["vulnerabilities"][0]
        assert vuln["cve_id"] == "CVE-2023-32681"
        assert vuln["is_cisa_kev"] is True
        assert vuln["ssvc_decision"] == "ACT"


class TestSbomMonitorApi(unittest.TestCase):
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
        claims = {"sub": "u-sbom", "preferred_username": "sbom_tester", "groups": ["Centinela Viewer"]}
        self._stack.enter_context(mock.patch.object(auth, "verify_token", lambda t: claims))
        sc.invalidate()
        cur = self.conn.cursor()
        cur.execute("INSERT INTO access_scopes (subject_type, subject, asset_prefix) VALUES ('user', 'sbom_tester', 'GitLab2/sbom/allowed')")

        self._tmp = self._stack.enter_context(tempfile.TemporaryDirectory())
        (Path(self._tmp) / "a.cdx.json").write_text(json.dumps(_sample_cdx("GitLab2/sbom/allowed", [])), encoding="utf-8")
        (Path(self._tmp) / "b.cdx.json").write_text(json.dumps(_sample_cdx("GitLab2/sbom/other", [])), encoding="utf-8")
        from auditors import sbom_export
        self._stack.enter_context(mock.patch.object(sbom_export, "SBOM_DIR", self._tmp))

        from fastapi.testclient import TestClient
        from main import app
        self.c = TestClient(app)
        self.h = {"Authorization": "Bearer " + "s" * 40}

    def tearDown(self):
        sc.invalidate()
        self.conn.rollback()
        self._stack.close()

    def test_sbom_monitor_filters_by_scope(self):
        r = self.c.get("/api/reports/sbom/monitor", headers=self.h)
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(data["assets_scanned"], 1)
        self.assertEqual(data["assets"][0]["asset_name"], "GitLab2/sbom/allowed")

        r403 = self.c.get("/api/reports/sbom/monitor?asset_name=GitLab2/sbom/other", headers=self.h)
        self.assertEqual(r403.status_code, 403)
