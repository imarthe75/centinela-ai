"""JSON mode in the cascade: a provider that rejects `response_format` costs ONE extra request, not one per call."""
import unittest

import centinela


class _Resp:
    def __init__(self, text):
        self.content = text
        self.usage_metadata = {"input_tokens": 3, "output_tokens": 4}


class _FakeLLM:
    """Rejects response_format like a provider without JSON mode; records every request."""
    def __init__(self, error=None):
        self.calls = []
        self.error = error

    def invoke(self, prompt, **kwargs):
        self.calls.append(kwargs)
        if "response_format" in kwargs and self.error:
            raise self.error
        return _Resp('{"riesgo_detectado": "x"}')


class JsonModeMemoryTest(unittest.TestCase):
    def setUp(self):
        self._saved = (centinela.groq_llm_2, centinela.groq_llm, centinela.gemini_client, dict(centinela.extra_llms),
                       centinela.nvidia_llm, centinela.openrouter_llm)
        centinela.groq_llm_2 = centinela.groq_llm = centinela.gemini_client = centinela.nvidia_llm = centinela.openrouter_llm = None
        centinela.extra_llms.clear()
        centinela._NO_JSON_MODE.discard("fake")

    def tearDown(self):
        (centinela.groq_llm_2, centinela.groq_llm, centinela.gemini_client, extra, centinela.nvidia_llm, centinela.openrouter_llm) = self._saved
        centinela.extra_llms.clear()
        centinela.extra_llms.update(extra)
        centinela._NO_JSON_MODE.discard("fake")

    def _run_twice(self, llm):
        centinela.extra_llms["fake"] = llm
        for _ in range(2):
            label, fn, _deadline = centinela._cascade_tiers("devuelve JSON", want_json=True)[0]
            self.assertEqual(label, "fake")
            self.assertIn("riesgo_detectado", fn({}))

    def test_unsupported_parameter_is_remembered(self):
        llm = _FakeLLM(Exception("Error code: 400 - {'error': 'response_format is not supported by this model'}"))
        self._run_twice(llm)
        # 1st call: JSON mode refused + plain retry; 2nd call: plain only.
        self.assertEqual([("response_format" in c) for c in llm.calls], [True, False, False])
        self.assertIn("fake", centinela._NO_JSON_MODE)

    def test_supported_json_mode_is_used_every_time(self):
        llm = _FakeLLM()
        self._run_twice(llm)
        self.assertEqual([("response_format" in c) for c in llm.calls], [True, True])

    def test_groq_failed_generation_retries_plain_without_memory(self):
        # Real Groq text on 2026-12-10: the SDK message lacks the 'json_validate_failed' code.
        llm = _FakeLLM(Exception("Error code: 400 - Failed to generate JSON. Please adjust your prompt. "
                                 "See 'failed_generation' for more details."))
        self._run_twice(llm)
        self.assertEqual([("response_format" in c) for c in llm.calls], [True, False, True, False])
        self.assertNotIn("fake", centinela._NO_JSON_MODE)

    def test_other_400_errors_are_not_swallowed(self):
        llm = _FakeLLM(Exception("Error code: 400 - context_length_exceeded"))
        centinela.extra_llms["fake"] = llm
        _label, fn, _d = centinela._cascade_tiers("x", want_json=True)[0]
        with self.assertRaises(Exception):
            fn({})
        self.assertEqual(len(llm.calls), 1)        # no blind retry: the cascade decides (cool-down / next tier)


if __name__ == "__main__":
    unittest.main()
