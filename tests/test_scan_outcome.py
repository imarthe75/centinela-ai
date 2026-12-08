"""Un motor que no pudo mirar no cierra hallazgos (ADR-0026, core/scan_outcome.py).

Casos reales contra la base de pruebas desechable: un hallazgo abierto de WSTG sobre un origen. Con el sitio respondiendo y sin
reproducirlo, se cierra; con el sitio caído (el sondeo falla), debe seguir abierto."""
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

import requests

from auditors import auditor_wstg, auditor_runtime_session
from core import db_manager, deduplication_engine as de
from core.scan_outcome import ScanOutcome, classify_error, TIMEOUT, UNREACHABLE, TOOL_ERROR

NAME = "test-scan-outcome-asset"


class _Quiet(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_POST = do_PUT = do_PATCH = do_OPTIONS = do_GET

    def log_message(self, *a):
        pass


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ClassifyTest(unittest.TestCase):
    def test_error_kinds(self):
        self.assertEqual(classify_error(requests.exceptions.ConnectTimeout()), TIMEOUT)
        self.assertEqual(classify_error(requests.exceptions.ConnectionError()), UNREACHABLE)
        self.assertEqual(classify_error(ConnectionRefusedError()), UNREACHABLE)
        self.assertEqual(classify_error(ValueError("bug")), TOOL_ERROR)

    def test_outcome_blocks_reconcile_only_when_a_probe_failed(self):
        ok = ScanOutcome("x", "t")
        self.assertTrue(ok.may_reconcile())
        bad = ScanOutcome("x", "t")
        bad.failed("p", requests.exceptions.ConnectionError("down"))
        self.assertFalse(bad.may_reconcile())
        self.assertIn("p (unreachable)", bad.summary())


class WstgReconcileTest(unittest.TestCase):
    def setUp(self):
        with db_manager.get_db_cursor() as cur:
            cur.execute("DELETE FROM vulnerability_log WHERE asset_id IN (SELECT id FROM infra_inventory WHERE asset_name = %s)", (NAME,))
            cur.execute("DELETE FROM infra_inventory WHERE asset_name = %s", (NAME,))
            cur.execute("INSERT INTO infra_inventory (asset_name, asset_type, endpoint) VALUES (%s, 'AppServer', 'x') RETURNING id::text", (NAME,))
            self.asset_id = cur.fetchone()[0]

    def tearDown(self):
        with db_manager.get_db_cursor() as cur:
            cur.execute("DELETE FROM vulnerability_log WHERE asset_id::text = %s", (self.asset_id,))
            cur.execute("DELETE FROM infra_inventory WHERE id::text = %s", (self.asset_id,))

    def _seed(self, origin):
        with db_manager.get_db_cursor() as cur:
            de.log_finding_deduplicated(cur, self.asset_id, "WSTG-CONF-05-DEBUG-ENDPOINTS", "MEDIUM", "seed", "wstg-perimeter",
                                        url_path=origin + "/metrics", open_status="OPEN", preserve_status=True)

    def _status(self):
        with db_manager.get_db_cursor() as cur:
            cur.execute("SELECT status FROM vulnerability_log WHERE asset_id::text = %s AND cve_id = 'WSTG-CONF-05-DEBUG-ENDPOINTS'", (self.asset_id,))
            return cur.fetchone()[0]

    def test_a_complete_scan_that_no_longer_reproduces_the_finding_closes_it(self):
        port = _free_port()
        srv = HTTPServer(("127.0.0.1", port), _Quiet)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            origin = f"http://127.0.0.1:{port}"
            self._seed(origin)
            auditor_wstg.audit_url_wstg(origin + "/", asset_id=self.asset_id, timeout=3)
        finally:
            srv.shutdown()
        self.assertEqual(self._status(), "RESOLVED")

    def test_a_scan_that_could_not_reach_the_site_leaves_the_finding_open(self):
        origin = f"http://127.0.0.1:{_free_port()}"          # nothing listens here: every probe fails
        self._seed(origin)
        auditor_wstg.audit_url_wstg(origin + "/", asset_id=self.asset_id, timeout=2)
        self.assertEqual(self._status(), "OPEN", "un sitio caído no equivale a un hallazgo corregido")


class RuntimeSessionReconcileTest(unittest.TestCase):
    def test_a_failed_profile_prevents_closing_findings(self):
        calls = []
        outcome = ScanOutcome(auditor_runtime_session.ENGINE, "a")
        outcome.failed("profile:admin", RuntimeError("worker crashed"))
        with mock.patch.object(de, "reconcile_resolved_findings", lambda *a, **k: calls.append(a) or 0):
            auditor_runtime_session._persist([], "00000000-0000-0000-0000-000000000000", outcome)
            self.assertEqual(calls, [])
            auditor_runtime_session._persist([], "00000000-0000-0000-0000-000000000000", ScanOutcome("x", "a"))
            self.assertEqual(len(calls), 1)


class ReconcileOutcomeGateTest(unittest.TestCase):
    def setUp(self):
        with db_manager.get_db_cursor() as cur:
            cur.execute("DELETE FROM vulnerability_log WHERE asset_id IN (SELECT id FROM infra_inventory WHERE asset_name = %s)", (NAME,))
            cur.execute("DELETE FROM infra_inventory WHERE asset_name = %s", (NAME,))
            cur.execute("INSERT INTO infra_inventory (asset_name, asset_type, endpoint) VALUES (%s, 'Repository', 'x') RETURNING id::text", (NAME,))
            self.asset_id = cur.fetchone()[0]
            de.log_finding_deduplicated(cur, self.asset_id, "SCA-CVE-2024-0001", "HIGH", "seed", "sca-native",
                                        url_path="requirements.txt:1", open_status="OPEN", preserve_status=True)

    def tearDown(self):
        with db_manager.get_db_cursor() as cur:
            cur.execute("DELETE FROM vulnerability_log WHERE asset_id::text = %s", (self.asset_id,))
            cur.execute("DELETE FROM infra_inventory WHERE id::text = %s", (self.asset_id,))

    def test_reconcile_aborts_when_outcome_has_failure(self):
        failed = ScanOutcome("sca-native", "repo")
        failed.failed("osv:PyPI", ConnectionError("OSV unreachable"))
        with db_manager.get_db_cursor() as cur:
            closed = de.reconcile_resolved_findings(cur, self.asset_id, "sca-native", set(), outcome=failed)
            self.assertEqual(closed, 0)
            cur.execute("SELECT status FROM vulnerability_log WHERE asset_id::text = %s", (self.asset_id,))
            self.assertEqual(cur.fetchone()[0], "OPEN")

        ok = ScanOutcome("sca-native", "repo")
        with db_manager.get_db_cursor() as cur:
            closed = de.reconcile_resolved_findings(cur, self.asset_id, "sca-native", set(), outcome=ok)
            self.assertEqual(closed, 1)
            cur.execute("SELECT status FROM vulnerability_log WHERE asset_id::text = %s", (self.asset_id,))
            self.assertEqual(cur.fetchone()[0], "RESOLVED")
