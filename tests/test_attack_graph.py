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
