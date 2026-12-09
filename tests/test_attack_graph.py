import unittest
from core import attack_graph


class TestAttackGraph(unittest.TestCase):
    def test_build_attack_storyline_structure(self):
        res = attack_graph.build_attack_storyline()
        self.assertIn("nodes", res)
        self.assertIn("relationships", res)
        self.assertIn("attack_paths_count", res)
        self.assertIn("blast_radius", res)
        self.assertIsInstance(res["nodes"], list)

    def test_compute_blast_radius_and_cypher(self):
        nodes = [
            {"id": "198.51.100.9", "type": "IP"},
            {"id": "api-prod", "type": "Host"},
            {"id": "db-dev", "type": "Host"},
            {"id": "CVE-2021-44228", "type": "CVE", "severity": "CRITICAL", "is_cisa_kev": True, "ssvc_decision": "ACT"},
            {"id": "CVE-2024-9999", "type": "CVE", "severity": "LOW", "is_cisa_kev": False, "ssvc_decision": "TRACK"},
        ]
        rels = [
            {"source": "198.51.100.9", "target": "api-prod", "type": "IMPACTO_SOBRE"},
            {"source": "api-prod", "target": "CVE-2021-44228", "type": "AFECTADO_POR"},
            {"source": "198.51.100.9", "target": "db-dev", "type": "IMPACTO_SOBRE"},
            {"source": "db-dev", "target": "CVE-2024-9999", "type": "AFECTADO_POR"},
        ]
        br = attack_graph.compute_blast_radius(nodes, rels)
        self.assertEqual(br["exposed_hosts_count"], 1)
        self.assertEqual(br["exposed_hosts"], ["api-prod"])
        self.assertEqual(br["critical_paths_count"], 1)
        self.assertEqual(br["critical_paths"][0]["cve_id"], "CVE-2021-44228")
        self.assertIn("is_cisa_kev", attack_graph.blast_radius_cypher())


if __name__ == "__main__":
    unittest.main()


# --- Regresión 2026-12-08: LIMIT 300 + purga borraba aristas abiertas; nodo CVE sobrescrito por el último activo -------------------
import contextlib  # noqa: E402
from unittest import mock  # noqa: E402

from core import db_manager  # noqa: E402


class _FakeResult(list):
    def single(self):
        return self[0] if self else None


class _FakeSession:
    def __init__(self, fail_on=None):
        self.queries = []
        self.fail_on = fail_on

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def run(self, query, **params):
        self.queries.append((query, params))
        if self.fail_on and self.fail_on in query:
            raise RuntimeError("neo4j write failed")
        if "RETURN count(r) AS purged" in query:
            return _FakeResult([{"purged": 4}])
        return _FakeResult([])


class _FakeDriver:
    def __init__(self, session):
        self.s, self.closed = session, False

    def session(self):
        return self.s

    def close(self):
        self.closed = True


class TestAttackGraphSync(unittest.TestCase):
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
        cur.execute("INSERT INTO infra_inventory (asset_name, asset_type, endpoint, criticality) VALUES ('ag-test-a', 'SERVER', 't', 'HIGH') RETURNING id")
        self.a = cur.fetchone()[0]
        cur.execute("INSERT INTO infra_inventory (asset_name, asset_type, endpoint, criticality) VALUES ('ag-test-b', 'SERVER', 't', 'LOW') RETURNING id")
        self.b = cur.fetchone()[0]
        rows = [(self.a, "CVE-2099-0001", "HIGH", None), (self.a, "CVE-2099-0001", "CRITICAL", 0.7),   # mismo par, dos motores
                (self.b, "CVE-2099-0001", "HIGH", 0.2)]
        rows += [(self.a, f"CVE-2099-{1000 + i}", "HIGH", None) for i in range(320)]                   # más que el antiguo LIMIT 300
        for aid, cve, sev, epss in rows:
            cur.execute("""INSERT INTO vulnerability_log (asset_id, cve_id, severity, description, status, scan_engine, epss_score)
                           VALUES (%s, %s, %s, 'd', 'OPEN', 'nuclei', %s)""", (aid, cve, sev, epss))

    def tearDown(self):
        self.conn.rollback()
        self._stack.close()

    def _mine(self, edges):
        return [e for e in edges if e["asset_id"] in (str(self.a), str(self.b))]

    def test_every_open_pair_is_synced_once_with_per_asset_severity(self):
        with db_manager.get_db_cursor() as cur:
            edges = self._mine(attack_graph.open_vuln_edges(cur))
        self.assertEqual(len(edges), 322)                                   # 321 pares de A + 1 de B, sin corte
        pair_a = [e for e in edges if e["asset_id"] == str(self.a) and e["cve_id"] == "CVE-2099-0001"]
        pair_b = [e for e in edges if e["asset_id"] == str(self.b) and e["cve_id"] == "CVE-2099-0001"]
        self.assertEqual(len(pair_a), 1)
        self.assertEqual(pair_a[0]["severity"], "CRITICAL")
        self.assertEqual(pair_a[0]["epss"], 0.7)
        self.assertEqual(pair_b[0]["severity"], "HIGH")
        node = [n for n in attack_graph.cve_node_rows(edges) if n["cve_id"] == "CVE-2099-0001"][0]
        self.assertEqual(node["severity"], "CRITICAL")                       # el nodo guarda el máximo, no el último activo
        self.assertEqual(node["epss"], 0.7)
        self.assertIsNone([e for e in edges if e["cve_id"] == "CVE-2099-1000"][0]["epss"])   # sin dato: no se inventa

    def test_purge_runs_only_after_every_batch_was_written(self):
        ok = _FakeSession()
        drv = _FakeDriver(ok)
        with mock.patch.object(attack_graph, "get_neo4j_driver", return_value=drv):
            res = attack_graph.build_attack_storyline()
        self.assertEqual(res["sync"]["status"], "ok")
        self.assertGreaterEqual(res["sync"]["edges_synced"], 322)
        self.assertEqual(res["sync"]["edges_purged"], 4)
        self.assertTrue(drv.closed)
        edge_rows = sum(len(p["rows"]) for q, p in ok.queries if "MERGE (h)-[r:AFECTADO_POR]->(cve)" in q)
        self.assertEqual(edge_rows, res["sync"]["edges_synced"])
        self.assertTrue(all(len(p["rows"]) <= attack_graph.SYNC_BATCH for q, p in ok.queries if "UNWIND" in q))

        failing = _FakeSession(fail_on="MERGE (h)-[r:AFECTADO_POR]->(cve)")
        drv2 = _FakeDriver(failing)
        with mock.patch.object(attack_graph, "get_neo4j_driver", return_value=drv2):
            res2 = attack_graph.build_attack_storyline()
        self.assertEqual(res2["sync"]["status"], "error")
        self.assertFalse(any("DELETE r" in q for q, _ in failing.queries))   # nada se purga si la sincronización no terminó
        self.assertTrue(drv2.closed)

    def test_disabled_driver_is_reported(self):
        with mock.patch.object(attack_graph, "get_neo4j_driver", return_value=None):
            self.assertEqual(attack_graph.build_attack_storyline()["sync"]["status"], "disabled")


def test_blast_radius_prefers_edge_properties_and_caps_list_not_counts():
    rels = [{"source": f"10.0.0.{i}", "target": "h1", "type": "IMPACTO_SOBRE"} for i in range(5)]
    rels.append({"source": "h1", "target": "CVE-X", "type": "AFECTADO_POR", "severity": "CRITICAL", "ssvc_decision": None})
    br = attack_graph.compute_blast_radius([{"id": "CVE-X", "severity": "LOW"}], rels, max_paths=2)
    assert br["critical_paths_count"] == 5 and len(br["critical_paths"]) == 2 and br["critical_paths_truncated"]
    assert br["critical_paths"][0]["ssvc_decision"] == "NO_EVALUADO"
