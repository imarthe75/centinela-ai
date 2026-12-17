"""Pruebas de evaluación continua, esquemas Pydantic v2 y caché determinística (ADR-0028 Fases 1-2)."""
import contextlib
import json
import time
import unittest
from unittest import mock

import centinela
from core import ai_schemas, ai_verdict_cache, db_manager
from core.ai_call_context import ai_call_context, current, current_meta
from scripts.eval_ai_verdicts import compute_eval_metrics


class AiSchemasAndCacheTest(unittest.TestCase):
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
        self._stack.enter_context(mock.patch.object(ai_verdict_cache, "_get_valkey", lambda: None))

    def tearDown(self):
        self.conn.rollback()
        self._stack.close()

    def test_schema_validation_accepts_fenced_json_and_aliases(self):
        raw = """Aquí está el análisis:
```json
{
  "vulnerability_name": "Inyección SQL en consulta nativa",
  "severity_level": "Alto",
  "real_severity": "Alto",
  "depende_de_supuesto": "false",
  "evidence_refs": ["src/Repo.java:42"],
  "business_impact": "Exposición de datos de clientes.",
  "remediation_steps": "Usar parámetros enlazados.",
  "fix_patch": "",
  "can_automate": "false"
}
```"""
        parsed, err = ai_schemas.parse_and_validate_verdict(raw)
        self.assertIsNone(err)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["riesgo_detectado"], "Inyección SQL en consulta nativa")
        self.assertEqual(parsed["referencias_evidencia"], ["src/Repo.java:42"])
        self.assertFalse(parsed["depende_de_supuesto"])
        self.assertFalse(parsed["can_automate"])

    def test_schema_validation_rejects_broken_or_empty_payloads(self):
        parsed, err = ai_schemas.parse_and_validate_verdict("solo texto sin json")
        self.assertIsNone(parsed)
        self.assertIn("json inválido", err)

        parsed2, err2 = ai_schemas.parse_and_validate_verdict('{"error": "rate_limit"}')
        self.assertIsNone(parsed2)
        self.assertIn("error", err2)

    def test_cache_roundtrip_refuses_conditional_and_injection(self):
        key = ai_verdict_cache.build_cache_key("fp-1", "2026-12-10.v2", "h1", "SQL-01", "HIGH", "SERVER")
        payload = {
            "executive_summary": "**Riesgo Detectado:** Ejemplo",
            "business_impact": "Impacto",
            "developer_steps": "Pasos",
            "remediation_script": "echo ok\necho verify",
            "fix_patch": "",
            "can_automate": True,
            "ai_real_severity": "Alto",
            "ai_depends_on_assumption": False,
            "injection_suspected": [],
            "evidence_refs": [],
            "ai_provider": "groq",
        }
        self.assertTrue(ai_verdict_cache.store_cached_verdict(key, "2026-12-10.v2", "h1", "SQL-01", "groq", payload))
        hit = ai_verdict_cache.get_cached_verdict(key)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["ai_provider"], "groq")

        # Refuses conditional & injection_suspected
        cond_payload = {**payload, "ai_depends_on_assumption": True}
        self.assertFalse(ai_verdict_cache.store_cached_verdict(key + "c", "2026-12-10.v2", "h1", "SQL-01", "groq", cond_payload))
        inj_payload = {**payload, "injection_suspected": ["ignore previous"]}
        self.assertFalse(ai_verdict_cache.store_cached_verdict(key + "i", "2026-12-10.v2", "h1", "SQL-01", "groq", inj_payload))
        unverified_payload = {**payload, "unverified_fix_patch": True}
        self.assertFalse(ai_verdict_cache.store_cached_verdict(key + "u", "2026-12-10.v2", "h1", "SQL-01", "groq", unverified_payload))

        deleted = ai_verdict_cache.invalidate_verdict_cache(prompt_version="2026-12-10.v2", rule_id="SQL-01")
        self.assertEqual(deleted, 1)
        self.assertIsNone(ai_verdict_cache.get_cached_verdict(key))

    def test_eval_metrics_and_prompt_version_tracking(self):
        with ai_call_context("correlation", None, prompt_version="v-test-eval", prompt_hash="abc123"):
            self.assertEqual(current(), ("correlation", None))
            self.assertEqual(current_meta()["prompt_version"], "v-test-eval")
            centinela._record_ai_usage("groq:qwen-test", True, {"prompt": 50, "completion": 20}, time.time(), verdict="Alto")
            centinela._record_ai_usage("groq:qwen-test", False, {}, time.time(), error_text="bad", error_kind="schema_invalid", verdict="schema_invalid")

        with db_manager.get_db_cursor() as cur:
            cur.execute(
                """INSERT INTO public.ai_gold_dataset
                   (finding_fingerprint, rule_id, asset_name, expected_verdict, reviewed_by)
                   VALUES ('gold-test-fp', 'TEST-RULE', 'org/app', 'CONFIRMED', 'qa-reviewer')"""
            )
            metrics = compute_eval_metrics(cur, prefix_filter="nonexistent-prefix-zzz")

        self.assertGreaterEqual(metrics["gold_dataset"]["active_total"], 1)
        self.assertTrue(metrics["gold_dataset"]["small_sample"])
        matches = [m for m in metrics["provider_metrics_30d"] if m["prompt_version"] == "v-test-eval"]
        self.assertEqual(len(matches), 1)
        # the schema_invalid row annotates the same (successful) call: one real provider call, counted once (2026-12-10)
        self.assertEqual(matches[0]["total_calls"], 1)
        self.assertEqual(matches[0]["ok_calls"], 1)
        self.assertEqual(matches[0]["schema_invalid"], 1)

    def test_call_ai_cascade_response_format_fallback(self):
        class StubLLM:
            def __init__(self):
                self.calls = 0

            def invoke(self, prompt_text, **kwargs):
                self.calls += 1
                if "response_format" in kwargs:
                    raise TypeError("unexpected keyword response_format")

                class Resp:
                    content = '{"riesgo_detectado": "Ok", "remediation_script": "echo ok && echo done"}'
                    usage_metadata = {"input_tokens": 10, "output_tokens": 5}

                return Resp()

        stub = StubLLM()
        with mock.patch.object(centinela, "groq_llm", stub), \
             mock.patch.object(centinela, "groq_llm_2", None), \
             mock.patch.object(centinela, "gemini_client", None), \
             mock.patch.object(centinela, "nvidia_llm", None), \
             mock.patch.object(centinela, "openrouter_llm", None), \
             mock.patch.object(centinela, "extra_llms", {}), \
             mock.patch.dict("os.environ", {"AI_TIER_MAX_DATA_CLASS": ""}):
            out = centinela.call_ai_cascade("Analiza este puerto abierto 8080", want_json=True)
        self.assertIsNotNone(out)
        self.assertIn("riesgo_detectado", out)
        self.assertEqual(stub.calls, 2)

    def test_gold_dataset_crud_and_rbac(self):
        from fastapi.testclient import TestClient
        from core import auth
        from main import app

        client = TestClient(app)
        headers = {"Authorization": "Bearer " + "a" * 40}
        viewer_claims = {"sub": "u-viewer", "preferred_username": "viewer1", "groups": ["Centinela Viewer"]}
        analyst_claims = {"sub": "u-analyst", "preferred_username": "analyst1", "groups": ["Centinela Analyst"]}
        env = {"API_AUTH_MODE": "enforce", "API_ROLE_MODE": "enforce", "ACCESS_SCOPE_DEFAULT": "all"}
        payload = {
            "finding_fingerprint": "fp-gold-rbac-1",
            "rule_id": "AUTHZ-NO-METHOD-AUTHZ",
            "asset_name": "GitLab/org/svc",
            "expected_verdict": "CONFIRMED",
            "notes": "Confirmado en revisión manual",
        }

        with mock.patch.dict("os.environ", env):
            with mock.patch.object(auth, "verify_token", lambda _t: viewer_claims):
                self.assertEqual(client.get("/api/ai-tokens/gold-dataset", headers=headers).status_code, 200)
                self.assertEqual(client.post("/api/ai-tokens/gold-dataset", json=payload, headers=headers).status_code, 403)

            with mock.patch.object(auth, "verify_token", lambda _t: analyst_claims):
                post_res = client.post("/api/ai-tokens/gold-dataset", json=payload, headers=headers)
                self.assertEqual(post_res.status_code, 200)
                created = post_res.json()
                self.assertEqual(created["reviewed_by"], "analyst1")
                entry_id = created["id"]

                listed = client.get("/api/ai-tokens/gold-dataset", headers=headers).json()
                self.assertTrue(any(it["id"] == entry_id for it in listed["items"]))

                with mock.patch.object(auth, "verify_token", lambda _t: viewer_claims):
                    self.assertEqual(client.delete(f"/api/ai-tokens/gold-dataset/{entry_id}", headers=headers).status_code, 403)

                self.assertEqual(client.delete("/api/ai-tokens/gold-dataset/not-a-uuid", headers=headers).status_code, 422)
                del_res = client.delete(f"/api/ai-tokens/gold-dataset/{entry_id}", headers=headers)
                self.assertEqual(del_res.status_code, 200)
                self.assertEqual(del_res.json()["status"], "deactivated")
                self.assertEqual(client.delete(f"/api/ai-tokens/gold-dataset/{entry_id}", headers=headers).status_code, 404)


if __name__ == "__main__":
    unittest.main()
