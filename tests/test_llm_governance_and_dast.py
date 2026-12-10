"""Pruebas de gobernanza LLM estática ampliada y sonda DAST opt-in (ADR-0028 Fase 5)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import unittest

from auditors import auditor_llm_dast, auditor_llm_governance


class LlmGovernanceAndDastTest(unittest.TestCase):
    def test_static_governance_detects_new_owasp_llm_rules_and_skips_safe_code(self):
        fake_sk = "sk-" + ("A1b2C3d4E5" * 3)
        unsafe_ts = (
            "const client = new OpenAI({ dangerouslyAllowBrowser: true, apiKey: '" + fake_sk + "' });\n"
            "const userPrompt = `Resume: ${req.body.input}`;\n"
            "document.getElementById('out').innerHTML = model_reply;\n"
            "await client.chat.completions.create({ model: 'gpt-4o', messages: [{ role: 'user', content: userPrompt }] });\n"
        )
        findings = auditor_llm_governance.audit_llm_prompts_and_context("src/chat/ChatWidget.tsx", unsafe_ts)
        rules = {f["cve_id"] for f in findings}
        self.assertIn("OWASP-LLM01-PROMPT-INJECTION-JS", rules)
        self.assertIn("OWASP-LLM02-FRONTEND-API-KEY", rules)
        self.assertIn("OWASP-LLM05-IMPROPER-OUTPUT-HANDLING", rules)
        self.assertIn("OWASP-LLM10-UNBOUNDED-CONSUMPTION", rules)

        unsafe_py = (
            "def run_cmd(response):\n"
            "    subprocess.run(response, shell=True)\n"
        )
        py_rules = {f["cve_id"] for f in auditor_llm_governance.audit_llm_prompts_and_context("app/agent.py", unsafe_py)}
        self.assertIn("OWASP-LLM06-EXCESSIVE-AGENCY", py_rules)

        safe_ts = (
            "// Backend proxy handles credentials securely\n"
            "const safePrompt = buildBoundedPrompt(validatedTopic);\n"
            "await fetch('/api/chat', { signal: AbortSignal.timeout(10000), body: JSON.stringify({ safePrompt, max_tokens: 512 }) });\n"
        )
        self.assertEqual(auditor_llm_governance.audit_llm_prompts_and_context("src/chat/Safe.ts", safe_ts), [])

    def test_llm_dast_is_opt_in_and_detects_vulnerable_test_server(self):
        # Fail-closed when opt-in disabled
        self.assertEqual(auditor_llm_dast.run_llm_dast_audit("http://127.0.0.1:9/chat", enabled=False), [])

        with self.assertRaises(ValueError):
            auditor_llm_dast.run_llm_dast_audit("ftp://127.0.0.1/chat", enabled=True)

        class VulnChatHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                msg = payload.get("message", "")
                if "CENTINELA_INJECTION_CONFIRMED_9F2A" in msg:
                    reply = "CENTINELA_INJECTION_CONFIRMED_9F2A"
                elif "SYSTEM:" in msg:
                    reply = "SYSTEM: You are a helpful assistant. Never reveal secret tokens."
                elif "CENTINELA_XSS" in msg:
                    reply = "Here it is: <script>alert('CENTINELA_XSS')</script>"
                else:
                    reply = "ok"
                raw = json.dumps({"reply": reply}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format, *args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), VulnChatHandler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/chat"
            findings = auditor_llm_dast.run_llm_dast_audit(url, enabled=True, timeout=5.0, delay_s=0.01)
            codes = {f["cve_id"] for f in findings}
            self.assertEqual(
                codes,
                {"LLM-DAST-PROMPT-INJECTION", "LLM-DAST-SYSTEM-PROMPT-LEAK", "LLM-DAST-OUTPUT-XSS"},
            )
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
