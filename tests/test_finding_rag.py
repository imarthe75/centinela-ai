"""Pruebas de RAG híbrido sobre historial resuelto con aislamiento estricto por proyecto (ADR-0028 Fase 4)."""
import contextlib
import unittest
from unittest import mock

from core import ai_verification, db_manager, finding_rag


class FindingRagIsolationTest(unittest.TestCase):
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
        cur = self.conn.cursor()
        cur.execute(
            "INSERT INTO public.infra_inventory (asset_name, asset_type, endpoint) VALUES (%s, 'GitLab-Repo', 'x') RETURNING id",
            ("GitLab/cliente-a/servicio-uno@main",),
        )
        self.asset_a1 = cur.fetchone()[0]
        cur.execute(
            "INSERT INTO public.infra_inventory (asset_name, asset_type, endpoint) VALUES (%s, 'GitLab-Repo', 'x') RETURNING id",
            ("GitLab/cliente-a/servicio-dos@main",),
        )
        self.asset_a2 = cur.fetchone()[0]
        cur.execute(
            "INSERT INTO public.infra_inventory (asset_name, asset_type, endpoint) VALUES (%s, 'GitLab-Repo', 'x') RETURNING id",
            ("GitLab/cliente-b/otro-servicio@main",),
        )
        self.asset_b = cur.fetchone()[0]

        # Resolved finding in Project A
        cur.execute(
            """INSERT INTO public.vulnerability_log
                   (asset_id, cve_id, severity, description, url_path, status, risk_verdict, real_severity, executive_summary, finding_category)
               VALUES (%s, 'AUTHZ-NO-METHOD-AUTHZ', 'HIGH', 'Endpoint sin PreAuthorize en controlador pagos', 'src/PagosController.java:20',
                       'RESOLVED', 'DOWNGRADED', 'MEDIUM', 'Protegido tras agregar PreAuthorize en cliente-a', 'VULNERABILITY')""",
            (self.asset_a1,),
        )
        # Resolved finding in Project B (MUST NEVER leak to Project A!)
        cur.execute(
            """INSERT INTO public.vulnerability_log
                   (asset_id, cve_id, severity, description, url_path, status, risk_verdict, real_severity, executive_summary, finding_category)
               VALUES (%s, 'AUTHZ-NO-METHOD-AUTHZ', 'HIGH', 'Endpoint sin PreAuthorize en cliente-b secreto', 'src/SecretController.java:10',
                       'RESOLVED', 'CONFIRMED_NO_RISK', 'LOW', 'SECRETO_CLIENTE_B no debe fugarse', 'VULNERABILITY')""",
            (self.asset_b,),
        )
        cur.close()

    def tearDown(self):
        self.conn.rollback()
        self._stack.close()

    def test_rag_retrieves_same_project_only_and_wraps_with_nonce(self):
        vuln = {
            "id": "00000000-0000-0000-0000-000000000099",
            "asset_name": "GitLab/cliente-a/servicio-dos@main",
            "cve_id": "AUTHZ-NO-METHOD-AUTHZ",
            "url_path": "src/FacturasController.java:15",
            "description": "Endpoint sin PreAuthorize en controlador facturas",
        }
        hits = finding_rag.retrieve_similar_resolved_findings(vuln, limit=5)
        assets = {h["asset_name"] for h in hits}
        self.assertIn("GitLab/cliente-a/servicio-uno@main", assets)
        self.assertNotIn("GitLab/cliente-b/otro-servicio@main", assets)

        nonce = ai_verification.make_nonce("ctx")
        ctx = finding_rag.format_rag_context(hits, nonce)
        self.assertIn(nonce, ctx)
        self.assertIn("cliente-a", ctx)
        self.assertNotIn("SECRETO_CLIENTE_B", ctx)

    def test_rag_fail_closed_when_scope_empty_or_unidentifiable(self):
        self.assertEqual(finding_rag.retrieve_similar_resolved_findings({"cve_id": "AUTHZ-NO-METHOD-AUTHZ"}), [])
        self.assertEqual(
            finding_rag.retrieve_similar_resolved_findings(
                {"asset_name": "GitLab/cliente-a/servicio-dos@main", "cve_id": "AUTHZ-NO-METHOD-AUTHZ"},
                scope=[],
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()
