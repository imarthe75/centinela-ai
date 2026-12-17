"""Pruebas de confiabilidad DBRE (SQL Zero-Downtime, IaC Resiliencia, pg_monitor y dr_drill_evidence)."""
import os
import unittest

from auditors.auditor_iac_k8s import audit_compose_reliability, audit_kubernetes_yaml
from auditors.auditor_pg_reliability import audit_postgres_reliability, evaluate_pg_metrics
from auditors.auditor_standards_rules import scan_standards_rules
from core import db_manager


class DbreReliabilityTest(unittest.TestCase):
    def test_sql_zero_downtime_positive_and_negative(self):
        bad_sql = (
            "CREATE INDEX ix_orders_status ON app.orders (status);\n"
            "ALTER TABLE app.orders ADD CONSTRAINT ck_total CHECK (total >= 0);\n"
            "ALTER TABLE app.orders ALTER COLUMN status TYPE varchar(64);\n"
        )
        codes = {f["cve_id"] for f in scan_standards_rules("db/002_alter.sql", bad_sql)}
        self.assertTrue(
            {
                "SQL-INDEX-NOT-CONCURRENT",
                "SQL-DDL-WITHOUT-LOCK-TIMEOUT",
                "SQL-CONSTRAINT-WITHOUT-NOT-VALID",
                "SQL-DESTRUCTIVE-DDL",
            }.issubset(codes),
            codes,
        )

        fk_bad = (
            "CREATE TABLE app.items (\n"
            "  id uuid PRIMARY KEY DEFAULT uuidv7(),\n"
            "  order_id uuid NOT NULL REFERENCES app.orders(id),\n"
            "  row_version integer NOT NULL DEFAULT 1\n"
            ");\n"
        )
        fk_codes = {f["cve_id"] for f in scan_standards_rules("db/003_items.sql", fk_bad)}
        self.assertIn("SQL-FK-WITHOUT-INDEX", fk_codes)

        good_sql = (
            "SET lock_timeout = '3s';\n"
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_orders_status ON app.orders (status);\n"
            "ALTER TABLE app.orders ADD CONSTRAINT ck_total CHECK (total >= 0) NOT VALID;\n"
            "ALTER TABLE app.orders VALIDATE CONSTRAINT ck_total;\n"
        )
        self.assertEqual(scan_standards_rules("db/004_safe.sql", good_sql), [])

        good_new = (
            "CREATE TABLE app.items (\n"
            "  id uuid PRIMARY KEY DEFAULT uuidv7(),\n"
            "  order_id uuid NOT NULL REFERENCES app.orders(id),\n"
            "  fecha_creacion timestamptz NOT NULL DEFAULT now(),\n"
            "  row_version integer NOT NULL DEFAULT 1\n"
            ");\n"
            "CREATE INDEX ix_items_order_id ON app.items (order_id);\n"
        )
        self.assertEqual(scan_standards_rules("db/005_items.sql", good_new), [])

    def test_iac_k8s_and_compose_reliability(self):
        k8s_bad = (
            "apiVersion: apps/v1\n"
            "kind: Deployment\n"
            "spec:\n"
            "  template:\n"
            "    spec:\n"
            "      containers:\n"
            "        - name: api\n"
            "          image: app:1.0\n"
        )
        k8s_codes = {f["cve_id"] for f in audit_kubernetes_yaml("deploy.yaml", k8s_bad)}
        self.assertEqual(
            k8s_codes,
            {"K8S-NO-READINESS-PROBE", "K8S-NO-LIVENESS-PROBE", "K8S-NO-RESOURCE-LIMITS"},
        )

        k8s_good = (
            "apiVersion: apps/v1\n"
            "kind: StatefulSet\n"
            "spec:\n"
            "  template:\n"
            "    spec:\n"
            "      containers:\n"
            "        - name: pg\n"
            "          readinessProbe:\n"
            "            exec:\n"
            "              command: ['pg_isready']\n"
            "          livenessProbe:\n"
            "            exec:\n"
            "              command: ['pg_isready']\n"
            "          resources:\n"
            "            limits:\n"
            "              memory: 1Gi\n"
        )
        self.assertEqual(audit_kubernetes_yaml("pg.yaml", k8s_good), [])

        compose_bad = (
            "services:\n"
            "  app:\n"
            "    image: python:3.12-slim\n"
            "  tester:\n"
            "    profiles: ['test']\n"
            "    image: python:3.12-slim\n"
        )
        comp_codes = {f["cve_id"] for f in audit_compose_reliability("docker-compose.yml", compose_bad)}
        self.assertEqual(comp_codes, {"IAC-COMPOSE-NO-HEALTHCHECK", "IAC-COMPOSE-NO-MEMORY-LIMIT"})

        compose_good = (
            "services:\n"
            "  app:\n"
            "    image: python:3.12-slim\n"
            "    healthcheck:\n"
            "      test: ['CMD', 'true']\n"
            "    deploy:\n"
            "      resources:\n"
            "        limits:\n"
            "          memory: 512M\n"
        )
        self.assertEqual(audit_compose_reliability("docker-compose.yml", compose_good), [])

    def test_pg_reliability_evaluator_covers_all_9_rules(self):
        bad_metrics = {
            "databases": [{"datname": "prod", "xid_age": 1_600_000_000}],
            "slots": [{"slot_name": "debezium_old", "slot_type": "logical", "active": False, "retained_bytes": 2_000_000_000}],
            "tables": [{"table": "app.events", "n_live_tup": 1000, "n_dead_tup": 200_000}],
            "settings": {
                "autovacuum": "off",
                "statement_timeout": "0",
                "idle_in_transaction_session_timeout": "0",
                "archive_mode": "off",
                "max_connections": "100",
            },
            "active_connections": 90,
            "archiver": {"archived_count": 10, "failed_count": 3},
        }
        codes = {f["cve_id"] for f in evaluate_pg_metrics(bad_metrics)}
        # Con archive_mode=off no se emite ARCHIVER-FAILING; probar ese aparte
        self.assertEqual(
            codes,
            {
                "PG-REL-XID-WRAPAROUND",
                "PG-REL-INACTIVE-REPL-SLOT",
                "PG-REL-AUTOVACUUM-OFF",
                "PG-REL-HIGH-DEAD-TUPLES",
                "PG-REL-NO-STATEMENT-TIMEOUT",
                "PG-REL-NO-IDLE-TX-TIMEOUT",
                "PG-REL-ARCHIVING-DISABLED",
                "PG-REL-HIGH-CONN-USAGE",
            },
        )
        arch_fail = {
            "databases": [],
            "slots": [],
            "tables": [],
            "settings": {"archive_mode": "on", "autovacuum": "on", "statement_timeout": "30000", "idle_in_transaction_session_timeout": "60000", "max_connections": "100"},
            "active_connections": 10,
            "archiver": {"archived_count": 50, "failed_count": 2},
        }
        self.assertEqual({f["cve_id"] for f in evaluate_pg_metrics(arch_fail)}, {"PG-REL-ARCHIVER-FAILING"})

        clean = {**arch_fail, "archiver": {"archived_count": 50, "failed_count": 0}}
        self.assertEqual(evaluate_pg_metrics(clean), [])

    @unittest.skipUnless(os.getenv("CENTINELA_TEST_RUN") == "1", "requiere centinela-test-db activa en run_tests.sh")
    def test_real_postgres_collection_and_dr_drill_table_rollback(self):
        with db_manager.get_db_connection() as conn:
            try:
                res = audit_postgres_reliability(None, conn=conn, persist=False)
                self.assertIn("databases", res["metrics"])
                self.assertTrue(len(res["metrics"]["databases"]) >= 1)

                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.dr_drill_evidence (
                            asset_name, drill_type, rto_target_minutes, rto_measured_minutes,
                            rpo_target_minutes, rpo_measured_minutes, passed, backup_source
                        )
                        VALUES ('Test/PgCluster', 'pitr_drill', 30, 12, 5, 1, true, 'pg_basebackup')
                        RETURNING id::text, passed
                        """
                    )
                    row = cur.fetchone()
                    self.assertIsNotNone(row[0])
                    self.assertTrue(row[1])
            finally:
                conn.rollback()


if __name__ == "__main__":
    unittest.main()
