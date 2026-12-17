"""Pure parts of the offline evaluation (scripts/eval_ai_offline.py): scoring, sampling and interleaving."""
import importlib.util
import os
import unittest

_spec = importlib.util.spec_from_file_location("eval_ai_offline", os.path.join(os.path.dirname(__file__), "..", "scripts", "eval_ai_offline.py"))
ev = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ev)


class JudgeTest(unittest.TestCase):
    def test_vulnerability_outcomes(self):
        self.assertEqual(ev.judge("Vulnerabilidad", "HIGH", "Nulo"), "false_dismissal")
        self.assertEqual(ev.judge("Vulnerabilidad", "HIGH", "Medio"), "vuln_lowered")
        self.assertEqual(ev.judge("Vulnerabilidad", "HIGH", "Alto"), "vuln_kept")
        self.assertEqual(ev.judge("Vulnerabilidad", "MEDIUM", "Crítico"), "vuln_kept")

    def test_false_positive_outcomes(self):
        self.assertEqual(ev.judge("Falso positivo", "MEDIUM", "Nulo"), "fp_dismissed")
        self.assertEqual(ev.judge("Falso positivo", "MEDIUM", "Bajo"), "fp_lowered")
        self.assertEqual(ev.judge("Falso positivo", "MEDIUM", "Medio"), "fp_missed")

    def test_unreadable_severity_is_not_guessed(self):
        self.assertEqual(ev.judge("Vulnerabilidad", "HIGH", ""), "unreadable")
        self.assertEqual(ev.judge("Vulnerabilidad", "HIGH", "depende"), "unreadable")


class SamplingTest(unittest.TestCase):
    def _rows(self):
        rows = [dict(group="g", cause="C1", analyst="Vulnerabilidad", id=f"a{i}") for i in range(30)]
        rows += [dict(group="g", cause="C2", analyst="Vulnerabilidad", id="b0")]
        rows += [dict(group="g", cause="F1", analyst="Falso positivo", id=f"f{i}") for i in range(5)]
        rows += [dict(group="g", cause="Q", analyst="Calidad", id="q0")]
        return rows

    def test_round_robin_reaches_rare_causes_and_skips_quality(self):
        s = ev.stratified_sample(self._rows(), per_class=4, seed=1)
        ids = {r["id"] for r in s}
        self.assertIn("b0", ids)                       # one noisy cause cannot fill the class
        self.assertNotIn("q0", ids)                    # "Calidad" is neither class
        self.assertEqual(sum(r["analyst"] == "Vulnerabilidad" for r in s), 4)
        self.assertEqual(sum(r["analyst"] == "Falso positivo" for r in s), 4)
        self.assertEqual(s, ev.stratified_sample(self._rows(), per_class=4, seed=1))  # reproducible

    def test_interleave_alternates_classes(self):
        items = [{"label": "Vulnerabilidad", "i": i} for i in range(3)] + [{"label": "Falso positivo", "i": i} for i in range(2)]
        labels = [x["label"] for x in ev.interleave(items)]
        self.assertEqual(labels[:4], ["Falso positivo", "Vulnerabilidad", "Falso positivo", "Vulnerabilidad"])
        self.assertEqual(len(labels), 5)


class SummaryTest(unittest.TestCase):
    def test_rates_exclude_failed_and_invalid_answers(self):
        res = [
            {"tier": "t", "label": "Vulnerabilidad", "outcome": "false_dismissal", "latency_ms": 1000, "tokens": 10},
            {"tier": "t", "label": "Vulnerabilidad", "outcome": "vuln_kept", "latency_ms": 3000, "tokens": 10},
            {"tier": "t", "label": "Falso positivo", "outcome": "fp_lowered", "latency_ms": 2000, "tokens": 10},
            {"tier": "t", "label": "Falso positivo", "outcome": "schema_invalid", "latency_ms": 2000, "tokens": 10},
            {"tier": "t", "label": "Vulnerabilidad", "outcome": "call_failed", "latency_ms": 9000},
        ]
        s = ev.summarize(res)["t"]
        self.assertEqual(s["answered"], 4)
        self.assertEqual(s["json_valid_pct"], 75.0)
        self.assertEqual(s["false_dismissal_pct"], 50.0)
        self.assertEqual(s["fp_recognised_pct"], 100.0)
        self.assertEqual(s["median_latency_s"], 2.0)
        self.assertTrue(s["small_sample"])


class BudgetTest(unittest.TestCase):
    def test_caps_cooldown_and_filter(self):
        import types
        a = types.SimpleNamespace(tiers="t1,t2,t3", dry_run=False, max_calls=3, max_per_tier=2)
        import time
        b = ev._Budget(a, cooling={"t3": time.time() + 600, "t2": time.time() - 1})
        self.assertFalse(b.allow("other"))            # not in --tiers: not counted as skipped
        self.assertTrue(b.allow("t1"))
        self.assertTrue(b.allow("t1"))
        self.assertFalse(b.allow("t1"))               # per-tier cap
        self.assertFalse(b.allow("t3"))               # cooling down
        self.assertTrue(b.allow("t2"))
        self.assertFalse(b.allow("t2"))               # total cap
        self.assertEqual(dict(b.skipped), {"max_per_tier:t1": 1, "cooldown:t3": 1, "max_calls": 1})

    def test_time_budget_stops_new_calls(self):
        import types
        b = ev._Budget(types.SimpleNamespace(tiers="", dry_run=False, max_calls=9, max_per_tier=9, time_budget_min=10), cooling={})
        self.assertTrue(b.allow("t1"))
        b.stop_at = 0
        self.assertFalse(b.allow("t1"))
        self.assertEqual(dict(b.skipped), {"time_budget": 1})

    def test_dry_run_never_calls(self):
        import types
        b = ev._Budget(types.SimpleNamespace(tiers="", dry_run=True, max_calls=9, max_per_tier=9), cooling={})
        self.assertFalse(b.allow("t1"))
        self.assertEqual(b.calls, 0)


class PreviousResultsTest(unittest.TestCase):
    def test_only_same_set_and_prompt_version_and_failed_calls_are_retried(self):
        import json
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            def run(name, set_path, pv, results):
                with open(os.path.join(d, f"ai_eval_run_{name}.json"), "w", encoding="utf-8") as fh:
                    json.dump({"set": set_path, "prompt_version": pv, "results": results}, fh)
            ok = {"vuln_id": "v1", "tier": "t", "outcome": "vuln_kept"}
            run("1", "data/evals/set_a.json", "v3", [ok, {"vuln_id": "v2", "tier": "t", "outcome": "call_failed"}])
            run("2", "data/evals/set_b.json", "v3", [{"vuln_id": "v9", "tier": "t", "outcome": "vuln_kept"}])
            run("3", "data/evals/set_a.json", "v2", [{"vuln_id": "v8", "tier": "t", "outcome": "vuln_kept"}])
            with open(os.path.join(d, "ai_eval_run_4.json"), "w", encoding="utf-8") as fh:
                fh.write("{roto")
            with mock.patch.object(ev, "EVAL_DIR", d):
                got = ev._previous_results("/app/data/evals/set_a.json", "v3")
        self.assertEqual(got, [ok])


class OllamaTierTest(unittest.TestCase):
    def test_request_shape_and_token_usage(self):
        from unittest import mock
        resp = mock.Mock()
        resp.json.return_value = {"message": {"content": ' {"severidad_real": "Alto"} '}, "prompt_eval_count": 3000, "eval_count": 400}
        with mock.patch("requests.post", return_value=resp) as post:
            label, fn, deadline = ev._ollama_tier("http://ollama:11434/", "m:9b", "PROMPT", 600)
            usage = {}
            self.assertEqual(fn(usage), '{"severidad_real": "Alto"}')
        self.assertEqual(label, "ollama:m:9b")
        self.assertEqual(deadline, 630)
        self.assertEqual(usage, {"prompt": 3000, "completion": 400})
        url = post.call_args.args[0]
        body = post.call_args.kwargs["json"]
        self.assertEqual(url, "http://ollama:11434/api/chat")
        self.assertEqual((body["format"], body["think"], body["stream"]), ("json", False, False))
        self.assertEqual(body["messages"][0]["content"], "PROMPT")
        self.assertEqual(post.call_args.kwargs["timeout"], 600)


class LocalTierNeverPausesTest(unittest.TestCase):
    def _fail(self, label):
        import types
        from unittest import mock
        cen = types.SimpleNamespace(
            CORRELATION_PROMPT_VERSION="v", _cooldown_seconds=lambda e: 180, _record_ai_usage=mock.Mock(),
            _call_with_hard_deadline=mock.Mock(side_effect=TimeoutError("Read timed out")))
        cooling = {}
        item = {"vuln_id": "v1", "label": "Vulnerabilidad", "rule": "R"}
        row = ev._call_and_score(cen, item, {"id": "v1", "severity": "HIGH"}, (label, lambda u: "", 10), "CLIENT_CODE", "h", cooling)
        self.assertEqual(row["outcome"], "call_failed")
        return cooling

    def test_local_timeout_does_not_pause(self):
        self.assertEqual(self._fail("ollama:m"), {})

    def test_cloud_failure_still_pauses(self):
        self.assertIn("groq", self._fail("groq"))


if __name__ == "__main__":
    unittest.main()
