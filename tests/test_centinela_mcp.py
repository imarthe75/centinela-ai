"""Servidor MCP de solo lectura (scripts/centinela_mcp.py, ADR-0026), probado contra la API real (TestClient) y la base de pruebas."""
import importlib.util
import os
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from core import db_manager

_spec = importlib.util.spec_from_file_location("centinela_mcp", Path(__file__).resolve().parents[1] / "scripts" / "centinela_mcp.py")
mcp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mcp)

NAME = "test-mcp-asset"
DESC = ("**Paquete:** lodash\n**Versión instalada:** 4.17.0\n**Manifiesto:** package.json\n**Actualización recomendada:** Actualice a 4.17.21\n"
        "**Alcanzabilidad:** REACHABLE\n")


class McpTest(unittest.TestCase):
    def setUp(self):
        self._env = mock.patch.dict(os.environ, {"API_AUTH_MODE": "off"})
        self._env.start()
        from main import app
        self.client = TestClient(app)
        with db_manager.get_db_cursor() as cur:
            cur.execute("DELETE FROM vulnerability_log WHERE asset_id IN (SELECT id FROM infra_inventory WHERE asset_name = %s)", (NAME,))
            cur.execute("DELETE FROM infra_inventory WHERE asset_name = %s", (NAME,))
            cur.execute("INSERT INTO infra_inventory (asset_name, asset_type, endpoint) VALUES (%s, 'GitLab-Repo', 'x') RETURNING id::text", (NAME,))
            aid = cur.fetchone()[0]
            cur.execute("""INSERT INTO vulnerability_log (asset_id, cve_id, severity, description, status, url_path, scan_engine, fingerprint_hash, real_severity, risk_verdict)
                           VALUES (%s, 'SCA-CVE-2026-9', 'CRITICAL', %s, 'OPEN', 'package.json:1', 'sca-native', 'mcp-fp1', 'MEDIUM', 'DOWNGRADED'),
                                  (%s, 'HARDCODED-SECRET', 'HIGH', 'secreto', 'OPEN', 'src/A.java:9', 'sast-native', 'mcp-fp2', NULL, NULL)""", (aid, DESC, aid))

    def tearDown(self):
        with db_manager.get_db_cursor() as cur:
            cur.execute("DELETE FROM vulnerability_log WHERE asset_id IN (SELECT id FROM infra_inventory WHERE asset_name = %s)", (NAME,))
            cur.execute("DELETE FROM infra_inventory WHERE asset_name = %s", (NAME,))
        self._env.stop()

    def fetch(self, path, query=None):
        r = self.client.get(path, params={k: v for k, v in (query or {}).items() if v is not None})
        if r.status_code >= 400:
            raise mcp.ApiError(r.status_code, r.text[:200])
        return r.json()

    def call(self, name, **args):
        resp = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}, self.fetch)
        return resp["result"]

    def test_the_surface_is_a_short_read_only_allow_list(self):
        tools = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, self.fetch)["result"]["tools"]
        names = [t["name"] for t in tools]
        self.assertEqual(sorted(names), ["check_readiness", "get_coverage", "get_findings", "get_scan_comparison", "get_vex", "list_assets"])
        for t in tools:
            self.assertNotIn("token", t["inputSchema"].get("properties", {}), "el token jamás es argumento de una herramienta")
            self.assertFalse(any(w in t["name"] for w in ("approve", "suppress", "delete", "create", "set_")))

    def test_findings_use_the_effective_severity_and_sort_worst_first(self):
        import json
        out = json.loads(self.call("get_findings", asset_name=NAME)["content"][0]["text"])
        self.assertEqual([(f["rule"], f["severity"]) for f in out["findings"]], [("HARDCODED-SECRET", "HIGH"), ("SCA-CVE-2026-9", "MEDIUM")])
        self.assertEqual(out["findings"][1]["raw_severity"], "CRITICAL")
        self.assertEqual(out["findings"][1]["verdict"], "DOWNGRADED")
        high = json.loads(self.call("get_findings", asset_name=NAME, min_severity="HIGH")["content"][0]["text"])
        self.assertEqual(high["matching"], 1)

    def test_vex_lists_the_cve_with_its_upgrade(self):
        import json
        out = json.loads(self.call("get_vex", asset_name=NAME)["content"][0]["text"])
        self.assertEqual(out["counts"], {"affected": 1})
        self.assertIn("4.17.21", out["statements"][0]["action_statement"])

    def test_readiness_reports_ready_on_a_healthy_deployment(self):
        import json
        out = json.loads(self.call("check_readiness")["content"][0]["text"])
        self.assertTrue(out["ready"])
        self.assertEqual(out["blockers"], [])

    def test_errors_are_reported_not_raised(self):
        res = self.call("get_findings")
        self.assertTrue(res["isError"])
        self.assertIn("asset_name", res["content"][0]["text"])
        bad = mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "approve_remediation"}}, self.fetch)
        self.assertEqual(bad["error"]["code"], -32601)

    def test_a_forbidden_endpoint_goes_to_unverified_not_to_blockers(self):
        def forbidden(path, query=None):
            if path == "/api/engines/status":
                raise mcp.ApiError(403, "rol insuficiente")
            return {"status": "ready", "schema": "ok"}
        out = mcp.tool_check_readiness(forbidden, {})
        self.assertTrue(out["ready"])
        self.assertTrue(any("motores" in u for u in out["unverified"]))

    def test_without_a_token_the_http_client_refuses(self):
        with mock.patch.dict(os.environ, {"CENTINELA_API_TOKEN": ""}):
            with self.assertRaises(mcp.ApiError):
                mcp.http_fetch("/api/health/ready")
