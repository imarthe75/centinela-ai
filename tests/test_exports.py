"""SARIF 2.1.0 y OpenVEX (core/exports.py, api/routers/reports.py; ADR-0026)."""
import unittest
from unittest import mock

from fastapi.testclient import TestClient

from core import db_manager, exports

SCA_DESC = ("**Archivo:** `package.json`\n**Paquete:** @angular/ssr\n**Versión instalada:** 19.2.1\n**Manifiesto:** package.json\n"
            "**Actualización recomendada:** Actualice a 22.1.7\n**Alcanzabilidad:** {reach}\n")


def row(**kw):
    base = {"cve_id": "SCA-CVE-2026-27738", "severity": "HIGH", "real_severity": None, "risk_verdict": None, "description": SCA_DESC.format(reach="REACHABLE"),
            "url_path": "package.json:1", "fingerprint_hash": "fp1", "finding_category": "VULNERABILITY", "status": "OPEN",
            "suppression_reason": None, "human_approved": False}
    base.update(kw)
    return base


class SarifTest(unittest.TestCase):
    def test_structure_levels_locations_and_fingerprint(self):
        doc = exports.sarif_for_asset("GitLab/x", [row(), row(cve_id="WCAG-1.1.1-IMG-MISSING-ALT", severity="MEDIUM", url_path="src/a.html:7", fingerprint_hash="fp2"),
                                                   row(cve_id="ZAP-10038", url_path="https://h/x", severity="LOW", fingerprint_hash="fp3")])
        self.assertEqual((doc["version"], doc["$schema"].endswith("sarif-2.1.0.json")), ("2.1.0", True))
        res = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
        self.assertEqual(res["SCA-CVE-2026-27738"]["level"], "error")
        self.assertEqual(res["WCAG-1.1.1-IMG-MISSING-ALT"]["locations"][0]["physicalLocation"]["region"]["startLine"], 7)
        self.assertEqual(res["ZAP-10038"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "https://h/x")
        self.assertEqual(res["ZAP-10038"]["level"], "note")
        self.assertEqual(res["SCA-CVE-2026-27738"]["partialFingerprints"]["centinelaFingerprint/v1"], "fp1")

    def test_effective_severity_wins_and_suppressed_findings_carry_a_suppression(self):
        doc = exports.sarif_for_asset("a", [row(severity="CRITICAL", real_severity="INFO", status="SUPPRESSED", suppression_reason="falso positivo")])
        r = doc["runs"][0]["results"][0]
        self.assertEqual((r["level"], r["properties"]["effectiveSeverity"]), ("note", "INFO"))
        self.assertEqual(r["suppressions"][0]["justification"], "falso positivo")

    def test_results_are_capped_and_the_cap_is_declared(self):
        many = [row(cve_id=f"R-{i}", fingerprint_hash=f"f{i}") for i in range(exports.MAX_RESULTS + 3)]
        run = exports.sarif_for_asset("a", many)["runs"][0]
        self.assertEqual((len(run["results"]), run["properties"]["truncated"]), (exports.MAX_RESULTS, True))


class VexTest(unittest.TestCase):
    def test_purl_by_ecosystem(self):
        self.assertEqual(exports.purl_of(SCA_DESC.format(reach="REACHABLE")), "pkg:npm/%40angular/ssr@19.2.1")
        mvn = "**Paquete:** org.postgresql:postgresql\n**Versión instalada:** 42.0.0\n**Manifiesto:** backend/pom.xml\n"
        self.assertEqual(exports.purl_of(mvn), "pkg:maven/org.postgresql/postgresql@42.0.0")
        self.assertIsNone(exports.purl_of("sin datos"))

    def test_statuses_and_their_honesty(self):
        rows = [row(),
                row(cve_id="SCA-CVE-2026-1", description=SCA_DESC.format(reach="UNREACHABLE"), fingerprint_hash="u"),
                row(cve_id="SCA-CVE-2026-2", status="SUPPRESSED", human_approved=True, suppression_reason="no se usa en producción", fingerprint_hash="s"),
                row(cve_id="SCA-CVE-2026-3", status="SUPPRESSED", human_approved=False, fingerprint_hash="n"),
                row(cve_id="SCA-CVE-2026-4", status="RESOLVED", fingerprint_hash="r")]
        by = {s["vulnerability"]["name"]: s for s in exports.openvex_for_asset("a", rows)["statements"]}
        self.assertEqual(by["CVE-2026-27738"]["status"], "affected")
        self.assertIn("22.1.7", by["CVE-2026-27738"]["action_statement"])
        self.assertEqual(by["CVE-2026-1"]["status"], "not_affected")
        self.assertIn("sin revisión humana", by["CVE-2026-1"]["impact_statement"])
        self.assertIn("no se usa en producción", by["CVE-2026-2"]["impact_statement"])
        self.assertNotIn("CVE-2026-3", by, "suprimido sin aprobación humana: sin declaración")
        self.assertNotIn("CVE-2026-4", by, "los resueltos no se declaran")

    def test_reviewed_only_drops_the_import_based_claim(self):
        rows = [row(cve_id="SCA-CVE-2026-1", description=SCA_DESC.format(reach="UNREACHABLE"))]
        doc = exports.openvex_for_asset("a", rows, reviewed_only=True)
        self.assertEqual([s["status"] for s in doc["statements"]], ["affected"])


class ExportEndpointsTest(unittest.TestCase):
    NAME = "test-exports-asset"

    def setUp(self):
        self._env = mock.patch.dict("os.environ", {"API_AUTH_MODE": "off"})
        self._env.start()
        from main import app
        self.c = TestClient(app)
        with db_manager.get_db_cursor() as cur:
            cur.execute("DELETE FROM vulnerability_log WHERE asset_id IN (SELECT id FROM infra_inventory WHERE asset_name = %s)", (self.NAME,))
            cur.execute("DELETE FROM infra_inventory WHERE asset_name = %s", (self.NAME,))
            cur.execute("INSERT INTO infra_inventory (asset_name, asset_type, endpoint) VALUES (%s, 'GitLab-Repo', 'x') RETURNING id::text", (self.NAME,))
            aid = cur.fetchone()[0]
            cur.execute("""INSERT INTO vulnerability_log (asset_id, cve_id, severity, description, status, url_path, scan_engine, fingerprint_hash)
                           VALUES (%s, 'SCA-CVE-2026-27738', 'HIGH', %s, 'OPEN', 'package.json:1', 'sca-native', 'test-exports-fp')""",
                        (aid, SCA_DESC.format(reach="REACHABLE")))

    def tearDown(self):
        with db_manager.get_db_cursor() as cur:
            cur.execute("DELETE FROM vulnerability_log WHERE asset_id IN (SELECT id FROM infra_inventory WHERE asset_name = %s)", (self.NAME,))
            cur.execute("DELETE FROM infra_inventory WHERE asset_name = %s", (self.NAME,))
        self._env.stop()

    def test_sarif_and_vex_endpoints_return_the_stored_finding(self):
        sarif = self.c.get("/api/reports/sarif", params={"asset_name": self.NAME})
        self.assertEqual(sarif.status_code, 200)
        self.assertEqual(sarif.json()["runs"][0]["results"][0]["ruleId"], "SCA-CVE-2026-27738")
        vex = self.c.get("/api/reports/vex", params={"asset_name": self.NAME})
        self.assertEqual(vex.status_code, 200)
        self.assertEqual(vex.json()["statements"][0]["products"][0]["@id"], "pkg:npm/%40angular/ssr@19.2.1")

    def test_an_asset_without_findings_gives_an_empty_valid_document(self):
        r = self.c.get("/api/reports/sarif", params={"asset_name": "no-existe-este-activo"})
        self.assertEqual((r.status_code, r.json()["runs"][0]["results"]), (200, []))
