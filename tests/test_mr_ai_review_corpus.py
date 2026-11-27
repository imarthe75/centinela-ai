"""Labelled golden-corpus benchmark for Centinela's deterministic MR AI review verification layer.

Validates the full deterministic pipeline (org `.agent/path-rules.json` loading, module bundling,
JSON control-character repair, deterministic line relocation, diff scoping, evidence verification,
deduplication, detector overlap suppression, adversarial refutation gating, and behavior impact summary)
across realistic multi-language MRs (Java Spring Boot, Python FastAPI, TypeScript Angular OIDC, SQL).

Note: tests the deterministic verification/calibration layer with curated model responses; live LLM
provider accuracy must still be measured separately when `MR_REVIEW_AI=1` is enabled in production.
"""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from auditors import mr_ai_review

ROOT = Path(__file__).resolve().parents[1]
org_PATH_RULES = ROOT / "kit" / "replace" / ".agent" / "path-rules.json"


class TestMrAiReviewGoldenCorpus(unittest.TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp(prefix="centinela-corpus-"))
        (self.repo / ".agent").mkdir(parents=True, exist_ok=True)
        shutil.copy2(org_PATH_RULES, self.repo / ".agent" / "path-rules.json")

    def tearDown(self):
        shutil.rmtree(self.repo, ignore_errors=True)

    def _write(self, rel: str, content: str) -> None:
        p = self.repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    def test_org_multi_language_corpus_precision_and_recall(self):
        # 1. Java Spring Boot controller (real logic bug: String == comparison + missing @PreAuthorize path rule)
        java_src = (
            "package mx.app.controller;\n"
            "public class OrdenController {\n"
            "    public boolean isAdmin(String role) {\n"
            "        return role == \"ADMIN\";\n"
            "    }\n"
            "}\n"
        )
        java_diff = (
            "@@ -1,2 +1,6 @@\n"
            " package mx.app.controller;\n"
            " public class OrdenController {\n"
            "+    public boolean isAdmin(String role) {\n"
            "+        return role == \"ADMIN\";\n"
            "+    }\n"
            " }\n"
        )
        self._write("src/main/java/mx/app/controller/OrdenController.java", java_src)

        # 2. Python webhook (real bug: division by zero on empty batch, reported with drifted line + raw newline in JSON)
        py_src = (
            "def avg_latency(samples):\n"
            "    total = sum(samples)\n"
            "    # compute mean latency\n"
            "    return total / len(samples)\n"
        )
        py_diff = (
            "@@ -0,0 +1,4 @@\n"
            "+def avg_latency(samples):\n"
            "+    total = sum(samples)\n"
            "+    # compute mean latency\n"
            "+    return total / len(samples)\n"
        )
        self._write("api/webhooks/metrics_webhook.py", py_src)

        # 3. Angular OIDC auth guard (false positive that adversarial refuter disproves with real line ref)
        ts_src = (
            "export function canActivate(auth: AuthService): boolean {\n"
            "  if (!auth || !auth.isAuthenticated()) return false;\n"
            "  return auth.hasPermission('ORDENES_VER');\n"
            "}\n"
        )
        ts_diff = (
            "@@ -0,0 +1,4 @@\n"
            "+export function canActivate(auth: AuthService): boolean {\n"
            "+  if (!auth || !auth.isAuthenticated()) return false;\n"
            "+  return auth.hasPermission('ORDENES_VER');\n"
            "+}\n"
        )
        self._write("src/app/auth/ordenes.guard.ts", ts_src)

        # 4. SQL migration (clean migration — must classify under database_migrations)
        sql_src = "CREATE TABLE orden (id uuid PRIMARY KEY DEFAULT uuidv7());\n"
        sql_diff = "@@ -0,0 +1,1 @@\n+CREATE TABLE orden (id uuid PRIMARY KEY DEFAULT uuidv7());\n"
        self._write("db/changelog/001_orden.sql", sql_src)

        changes = [
            {"new_path": "src/main/java/mx/app/controller/OrdenController.java", "diff": java_diff},
            {"new_path": "api/webhooks/metrics_webhook.py", "diff": py_diff},
            {"new_path": "src/app/auth/ordenes.guard.ts", "diff": ts_diff},
            {"new_path": "db/changelog/001_orden.sql", "diff": sql_diff},
        ]
        added_by_file = {
            "src/main/java/mx/app/controller/OrdenController.java": {3, 4, 5},
            "api/webhooks/metrics_webhook.py": {1, 2, 3, 4},
            "src/app/auth/ordenes.guard.ts": {1, 2, 3, 4},
            "db/changelog/001_orden.sql": {1},
        }

        # Curated model responses mixing 2 TRUE POSITIVES + 3 FALSE POSITIVES (hallucinated ref, out-of-diff, refutable HIGH):
        hunter_raw = (
            '{"hallazgos": ['
            # TP 1: Java reference equality bug (CWE-595)
            '{"archivo": "src/main/java/mx/app/controller/OrdenController.java", "linea": 4, '
            '"codigo": "return role == \\"ADMIN\\";", "cwe": "CWE-595", "severidad": "ALTA", '
            '"descripcion": "Compara cadenas Java con == en lugar de equals, puede fallar en ejecución.", '
            '"evidencia": ["src/main/java/mx/app/controller/OrdenController.java:4"]},'
            # TP 2: Python div-by-zero with drifted line (12 -> relocated to 4) + raw newline inside JSON string
            '{"archivo": "api/webhooks/metrics_webhook.py", "linea": 12, '
            '"codigo": "return total / len(samples)", "cwe": "CWE-369", "severidad": "MEDIA", '
            '"descripcion": "Si samples llega vacío\nocasiona ZeroDivisionError.", '
            '"evidencia": ["api/webhooks/metrics_webhook.py:12"]},'
            # FP 1: Refutable HIGH on Angular guard (line 2 already checks !auth)
            '{"archivo": "src/app/auth/ordenes.guard.ts", "linea": 3, '
            '"cwe": "CWE-476", "severidad": "ALTA", '
            '"descripcion": "auth podría ser nulo al invocar hasPermission sin validación.", '
            '"evidencia": ["src/app/auth/ordenes.guard.ts:3"]},'
            # FP 2: Hallucinated line citation (line 999 does not exist)
            '{"archivo": "db/changelog/001_orden.sql", "linea": 1, '
            '"cwe": "CWE-20", "severidad": "ALTA", '
            '"descripcion": "Cita inventada en migración SQL.", '
            '"evidencia": ["db/changelog/001_orden.sql:999"]},'
            # FP 3: Out of diff file
            '{"archivo": "README.md", "linea": 1, '
            '"cwe": "CWE-20", "severidad": "BAJA", '
            '"descripcion": "Archivo no modificado.", '
            '"evidencia": ["README.md:1"]}'
            ']}'
        )

        prompts_seen = []

        def corpus_ask(prompt: str) -> str:
            prompts_seen.append(prompt)
            if len(prompts_seen) == 1:
                return hunter_raw
            if "OrdenController.java" in prompt:
                return json.dumps({
                    "veredicto": "confirmado",
                    "referencias": ["src/main/java/mx/app/controller/OrdenController.java:4"],
                    "razon": "No hay interning garantizado para role; == es incorrecto.",
                })
            if "ordenes.guard.ts" in prompt:
                return json.dumps({
                    "veredicto": "refutado",
                    "referencias": ["src/app/auth/ordenes.guard.ts:2"],
                    "razon": "La línea 2 verifica `!auth` antes de llamar a `hasPermission`.",
                })
            return '{"veredicto": "inconcluso", "referencias": [], "razon": "sin contexto"}'

        result = mr_ai_review.run_ai_review(
            changes=changes,
            added_by_file=added_by_file,
            repo_dir=str(self.repo),
            deterministic=[],
            ask=corpus_ask,
            mr_title="feat: alta de órdenes y métricas",
        )

        # Verify org path-rules matched all 4 surfaces!
        self.assertIn("spring-controllers-authz-openapi", result["path_rules_applied"])
        self.assertIn("webhooks-fail-closed", result["path_rules_applied"])
        self.assertIn("authentik-oidc-angular-auth", result["path_rules_applied"])
        self.assertIn("org-sql-liquibase-audit", result["path_rules_applied"])

        # Deterministic verification layer must keep EXACTLY the 2 true positives (precision=1.0, recall=1.0).
        kept_pairs = {(f["path"], f["line"], f["cwe"]) for f in result["findings"]}
        expected_tps = {
            ("src/main/java/mx/app/controller/OrdenController.java", 4, "CWE-595"),
            ("api/webhooks/metrics_webhook.py", 4, "CWE-369"),
        }
        self.assertEqual(kept_pairs, expected_tps)
        self.assertEqual(result["relocated"], 1)
        self.assertEqual(result["refuted"], 1)
        self.assertEqual(result["drops"]["evidencia_no_verificable"], 1)
        self.assertEqual(result["drops"]["fuera_del_diff"], 1)

        # Deterministic behavior impact summary covers all 4 areas without extra LLM calls.
        cats = result["behavior_impact"]["categories"]
        self.assertIn("api_endpoints", cats)
        self.assertIn("database_migrations", cats)
        self.assertIn("security_auth", cats)
        self.assertEqual(result["behavior_impact"]["lines_added"], 12)


if __name__ == "__main__":
    unittest.main()
