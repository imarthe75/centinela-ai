"""Unit tests for the deterministic MR AI review enhancements (Alibaba OCR hybrid patterns)."""
import json
import os
import shutil
import tempfile
import unittest

from unittest import mock

from auditors import mr_ai_review


class TestMrAiReviewEnhancements(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp(prefix="centinela-mrai-")

    def tearDown(self):
        shutil.rmtree(self.repo, ignore_errors=True)

    def _write(self, rel: str, content: str) -> None:
        full = os.path.join(self.repo, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(content)

    def test_negative_guidance_and_path_rules_injected_as_untrusted(self):
        self._write(
            ".agent/path-rules.json",
            json.dumps(
                {
                    "rules": [
                        {
                            "name": "spring-authz",
                            "patterns": ["**/controller/*.java", "*Controller.java"],
                            "instructions": "Verifica @PreAuthorize en todo endpoint mutante.",
                        },
                        {
                            "name": "unrelated-sql",
                            "patterns": ["**/*.sql"],
                            "instructions": "Solo SQL.",
                        },
                    ]
                }
            ),
        )
        matched = mr_ai_review.load_repo_path_rules(
            self.repo,
            ["src/main/java/app/controller/OrdenController.java", "README.md"],
        )
        self.assertEqual([r["name"] for r in matched], ["spring-authz"])

        prompt = mr_ai_review.build_hunter_prompt(
            [{"path": "src/main/java/app/controller/OrdenController.java", "text": "L10+ @PostMapping\n", "added": 1}],
            path_rules=matched,
        )
        self.assertIn("QUÉ NO REPORTAR", prompt)
        self.assertIn("REGLAS QUIRÚRGICAS POR RUTA", prompt)
        self.assertIn("reglas_por_ruta", prompt)
        self.assertIn("spring-authz", prompt)
        self.assertNotIn("unrelated-sql", prompt)

    def test_json_control_character_repair(self):
        broken_json = (
            '{"hallazgos": [{"archivo": "app/service.py", "linea": 12, '
            '"codigo": "return total / count", "cwe": "CWE-369", "severidad": "ALTA", '
            '"descripcion": "División sin comprobar cero\nen el denominador.", '
            '"evidencia": ["app/service.py:12"]}]}'
        )
        parsed = mr_ai_review.parse_hunter_response(broken_json)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["path"], "app/service.py")
        self.assertEqual(parsed[0]["line"], 12)
        self.assertEqual(parsed[0]["code"], "return total / count")
        self.assertIn("en el denominador", parsed[0]["description"])

    def test_relocate_line_in_file_fixes_drifted_line_and_blocks_traversal(self):
        lines = [f"x_{i} = {i}" for i in range(1, 30)]
        lines[14] = "    return amount / divisor"  # line 15 (1-based)
        self._write("src/billing.py", "\n".join(lines) + "\n")

        # Model drifted to line 22 while actual added line is 15.
        relocated = mr_ai_review.relocate_line_in_file(
            self.repo, "src/billing.py", 22, "return amount / divisor"
        )
        self.assertEqual(relocated, 15)

        # Path traversal must be rejected.
        self.assertIsNone(
            mr_ai_review.relocate_line_in_file(self.repo, "../etc/passwd", 1, "root:")
        )

        # End-to-end inside postprocess: drifted finding is rescued onto the real added line.
        findings = [
            {
                "path": "src/billing.py",
                "line": 22,
                "code": "return amount / divisor",
                "cwe": "CWE-369",
                "severity": "HIGH",
                "description": "División entre divisor que puede ser cero sin validación previa.",
                "evidence": ["src/billing.py:22"],
            }
        ]
        kept, drops = mr_ai_review.postprocess(
            findings,
            added_by_file={"src/billing.py": {15}},
            repo_dir=self.repo,
            deterministic=[],
        )
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["line"], 15)
        self.assertEqual(kept[0]["relocated_from"], 22)
        self.assertEqual(kept[0]["evidence_valid"], ["src/billing.py:15"])
        self.assertEqual(drops["fuera_del_diff"], 0)

    def test_bundle_changes_groups_by_module_and_respects_budget(self):
        changes = [
            {"new_path": "src/auth/login.py", "diff": "@@ -1,1 +1,4 @@\n+a = 1\n+b = 2\n+c = 3\n"},
            {"new_path": "src/auth/token.py", "diff": "@@ -1,1 +1,3 @@\n+d = 4\n+e = 5\n"},
            {"new_path": "src/billing/calc.py", "diff": "@@ -1,1 +1,2 @@\n+f = 6\n"},
        ]
        bundles = mr_ai_review.bundle_changes(changes, max_files_per_bundle=2, max_bundles=2)
        self.assertEqual(len(bundles), 2)
        self.assertEqual([r["path"] for r in bundles[0]], ["src/auth/login.py", "src/auth/token.py"])
        self.assertEqual([r["path"] for r in bundles[1]], ["src/billing/calc.py"])

    def test_summarize_behavior_impact_deterministic_classification(self):
        changes = [
            {
                "new_path": "src/auth/UserController.java",
                "diff": "@@ -1,2 +1,4 @@\n+@PostMapping(\"/api/v1/users\")\n+public void createUser() {}\n",
            },
            {
                "new_path": "db/changelog/001_users.sql",
                "diff": "@@ -0,0 +1,2 @@\n+CREATE TABLE users (id uuid);\n",
            },
            {
                "new_path": "requirements.txt",
                "diff": "@@ -1,1 +1,1 @@\n-flask==2.0\n+flask==3.0\n",
            },
            {
                "new_path": "tests/test_users.py",
                "diff": "@@ -0,0 +1,2 @@\n+def test_create_user():\n+    assert True\n",
            },
        ]
        impact = mr_ai_review.summarize_behavior_impact(changes)
        self.assertEqual(impact["files_total"], 4)
        self.assertEqual(impact["lines_added"], 6)
        self.assertEqual(impact["lines_removed"], 1)
        self.assertIn("src/auth/UserController.java", impact["categories"]["api_endpoints"])
        self.assertIn("src/auth/UserController.java", impact["categories"]["security_auth"])
        self.assertIn("db/changelog/001_users.sql", impact["categories"]["database_migrations"])
        self.assertIn("requirements.txt", impact["categories"]["dependencies"])
        self.assertIn("tests/test_users.py", impact["categories"]["tests"])
        self.assertTrue(any("@PostMapping" in s for s in impact["added_signatures"]))

    def test_run_ai_review_returns_behavior_impact_and_relocated_count(self):
        self._write("src/app.py", "a = 1\nb = 2\nc = 3\nres = total / count\n")
        changes = [
            {"new_path": "src/app.py", "diff": "@@ -1,3 +1,4 @@\n a = 1\n b = 2\n c = 3\n+res = total / count\n"}
        ]
        calls = []

        def fake_ask(prompt: str) -> str:
            calls.append(prompt)
            if len(calls) == 1:
                return json.dumps(
                    {
                        "hallazgos": [
                            {
                                "archivo": "src/app.py",
                                "linea": 10,
                                "codigo": "res = total / count",
                                "cwe": "CWE-369",
                                "severidad": "MEDIA",
                                "descripcion": "División entre count que puede ser cero sin comprobación previa.",
                                "evidencia": ["src/app.py:10"],
                            }
                        ]
                    }
                )
            return '{"veredicto": "confirmado", "referencias": [], "razon": "sin validación previa"}'

        res = mr_ai_review.run_ai_review(
            changes=changes,
            added_by_file={"src/app.py": {4}},
            repo_dir=self.repo,
            deterministic=[],
            ask=fake_ask,
            mr_title="feat: cálculo promedio",
        )
        self.assertEqual(res["status"], "reviewed")
        self.assertEqual(res["relocated"], 1)
        self.assertEqual(len(res["findings"]), 1)
        self.assertEqual(res["findings"][0]["line"], 4)
        self.assertEqual(res["behavior_impact"]["lines_added"], 1)
        self.assertEqual(res["execution_report"]["calls_made"], 1)
        self.assertIsNone(res["execution_report"]["aborted_reason"])

    def test_failure_streak_circuit_breaker_stops_after_consecutive_failures(self):
        changes = [
            {"new_path": "src/a/one.py", "diff": "@@ -0,0 +1,2 @@\n+x = 1\n+y = 2\n"},
            {"new_path": "src/b/two.py", "diff": "@@ -0,0 +1,2 @@\n+z = 3\n+w = 4\n"},
            {"new_path": "src/c/three.py", "diff": "@@ -0,0 +1,2 @@\n+p = 5\n+q = 6\n"},
        ]
        call_count = 0

        def always_fail(prompt: str):
            nonlocal call_count
            call_count += 1
            return None

        prev_b = os.environ.get("MR_REVIEW_AI_MAX_BUNDLES")
        prev_s = os.environ.get("MR_REVIEW_AI_MAX_FAILURE_STREAK")
        os.environ["MR_REVIEW_AI_MAX_BUNDLES"] = "3"
        os.environ["MR_REVIEW_AI_MAX_FAILURE_STREAK"] = "2"
        try:
            # Force 1 file per bundle by monkeypatching bundle_changes default max_files_per_bundle=1
            orig = mr_ai_review.bundle_changes
            mr_ai_review.bundle_changes = lambda ch, max_bundles=1: orig(ch, max_files_per_bundle=1, max_bundles=max_bundles)
            try:
                res = mr_ai_review.run_ai_review(
                    changes=changes,
                    added_by_file={"src/a/one.py": {1, 2}, "src/b/two.py": {1, 2}, "src/c/three.py": {1, 2}},
                    repo_dir=self.repo,
                    deterministic=[],
                    ask=always_fail,
                )
            finally:
                mr_ai_review.bundle_changes = orig
        finally:
            if prev_b is None:
                os.environ.pop("MR_REVIEW_AI_MAX_BUNDLES", None)
            else:
                os.environ["MR_REVIEW_AI_MAX_BUNDLES"] = prev_b
            if prev_s is None:
                os.environ.pop("MR_REVIEW_AI_MAX_FAILURE_STREAK", None)
            else:
                os.environ["MR_REVIEW_AI_MAX_FAILURE_STREAK"] = prev_s

        self.assertEqual(res["status"], "unavailable")
        self.assertEqual(call_count, 2)
        self.assertEqual(res["execution_report"]["aborted_reason"], "failure_streak")
        self.assertEqual(res["execution_report"]["failures"], 2)

    def test_postprocess_attaches_verified_suggestion_only_when_git_apply_succeeds(self):
        import subprocess
        self._write("src/auth.java", 'public boolean ok(String r) {\n    return r == "ADMIN";\n}\n')
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        subprocess.run(["git", "-C", self.repo, "init", "-q"], check=True, env=env)
        subprocess.run(["git", "-C", self.repo, "add", "-A"], check=True, env=env)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "init"], check=True, env=env)

        findings = [
            {
                "path": "src/auth.java",
                "line": 2,
                "code": 'return r == "ADMIN";',
                "suggested_code": 'return "ADMIN".equals(r);',
                "cwe": "CWE-595",
                "severity": "HIGH",
                "description": "Usa == en lugar de equals para cadenas Java.",
                "evidence": ["src/auth.java:2"],
            }
        ]
        kept, _ = mr_ai_review.postprocess(findings, {"src/auth.java": {2}}, self.repo, [])
        self.assertEqual(len(kept), 1)
        self.assertIn("verified_suggestion", kept[0])
        self.assertIn('    return "ADMIN".equals(r);', kept[0]["verified_suggestion"]["gitlab_block"])


if __name__ == "__main__":
    unittest.main()


class TestPartialAiCoverage(unittest.TestCase):
    """Regresión 2026-12-08: con el corte por fallos, `files_reviewed` listaba archivos que el modelo nunca vio."""

    def test_files_not_answered_are_reported_as_not_reviewed(self):
        changes = [{"new_path": "src/a/one.py", "diff": "@@ -0,0 +1,2 @@\n+x = 1\n+y = 2\n"},
                   {"new_path": "src/b/two.py", "diff": "@@ -0,0 +1,1 @@\n+z = 3\n"}]
        answers = iter(['{"hallazgos": []}', None, None])
        orig = mr_ai_review.bundle_changes
        mr_ai_review.bundle_changes = lambda ch, max_bundles=1: orig(ch, max_files_per_bundle=1, max_bundles=2)
        try:
            with mock.patch.dict("os.environ", {"MR_REVIEW_AI_MAX_FAILURE_STREAK": "1", "MR_REVIEW_AI_MAX_REFUTE": "0"}):
                res = mr_ai_review.run_ai_review(changes=changes, added_by_file={}, repo_dir=None, deterministic=[],
                                                 ask=lambda p: next(answers))
        finally:
            mr_ai_review.bundle_changes = orig
        self.assertEqual(res["status"], "reviewed")
        self.assertTrue(res["partial"])
        self.assertEqual(res["files_reviewed"], ["src/a/one.py"])
        self.assertEqual(res["files_not_reviewed"], ["src/b/two.py"])
