"""Cada llamada a la IA queda con su propósito y su hallazgo, y el costo por hallazgo se calcula de esas filas (migración 0011)."""
import time
import unittest
import uuid

import centinela
from core import ai_status, db_manager
from core.ai_call_context import ai_call_context, current

TIER = "test-tier:purpose"


class AiUsagePurposeTest(unittest.TestCase):
    def tearDown(self):
        with db_manager.get_db_cursor() as cur:
            cur.execute("DELETE FROM public.ai_provider_usage WHERE tier = %s", (TIER,))

    def _rows(self):
        with db_manager.get_db_cursor() as cur:
            cur.execute("SELECT ok, purpose, vuln_id::text FROM public.ai_provider_usage WHERE tier = %s ORDER BY ts", (TIER,))
            return cur.fetchall()

    def test_context_is_recorded_and_restored(self):
        v = str(uuid.uuid4())
        with ai_call_context("correlation", v):
            self.assertEqual(current(), ("correlation", v))
            centinela._record_ai_usage(TIER, False, {}, time.time(), error_text="429", cooldown_secs=60)
            centinela._record_ai_usage(TIER, True, {"prompt": 900, "completion": 100}, time.time() - 2)
        centinela._record_ai_usage(TIER, True, {"prompt": 10, "completion": 5}, time.time())
        self.assertEqual(current(), (None, None))
        self.assertEqual(self._rows(), [(False, "correlation", v), (True, "correlation", v), (True, None, None)])

    def test_cost_per_finding(self):
        a, b = str(uuid.uuid4()), str(uuid.uuid4())
        with ai_call_context("verification", a):
            centinela._record_ai_usage(TIER, False, {}, time.time(), error_text="timeout", cooldown_secs=180)
            centinela._record_ai_usage(TIER, True, {"prompt": 600, "completion": 400}, time.time())
        with ai_call_context("verification", b):
            centinela._record_ai_usage(TIER, True, {"prompt": 800, "completion": 200}, time.time())
        row = next(r for r in ai_status.usage_by_purpose(1)["rows"] if r["purpose"] == "verification")
        # other verification calls may exist in the test database: check this test's share through the lower bounds
        self.assertGreaterEqual(row["findings"], 2)
        self.assertGreaterEqual(row["tokens"], 2000)
        self.assertGreaterEqual(row["failed_calls"], 1)
        self.assertIsNotNone(row["tokens_per_finding"])
        self.assertIsInstance(row["p95_ok_seconds"], float)
        self.assertGreaterEqual(row["p95_ok_seconds"], 0.0)

    def test_unknown_purpose_is_rejected(self):
        with self.assertRaises(ValueError):
            with ai_call_context("correlacion"):
                pass


if __name__ == "__main__":
    unittest.main()
