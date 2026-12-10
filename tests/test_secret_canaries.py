"""Canarios de secretos (ADR-0026, idea de `test_pii_canaries` de auto-ontology).

Se siembran valores falsos con formas de secreto distintas y se comprueba que NO aparecen en ningún punto por donde un valor puede salir:
el prompt que llega al proveedor de IA y la descripción/ubicación de un hallazgo SAST. Cada prueba exige también que un texto no secreto
SÍ pase: una prueba que no deja pasar nada no demuestra nada."""
import unittest
from unittest import mock

import centinela
from auditors import auditor_master_vulnerabilities as sast

CANARIES = {
    "properties": ("spring.datasource.password=", "canary-pw-7f3a9c1e"),
    "json": ('{"apiKey": "', "canary-key-41d2b8e5\"}"),
    "uri": ("jdbc:postgresql://svc:", "canary-uri-9c0e5a73@192.0.2.16/db"),
    "gitlab_token": ("", "glpat-canaryabcdefghijklmnop"),
    "jwt": ("", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.canarysignature123456"),
    "private_key": ("", "-----BEGIN RSA PRIVATE KEY-----\nMIIEcanaryprivatekeybody\n-----END RSA PRIVATE KEY-----"),
}
MARKER = "marcador-visible-no-secreto"


def _secret_text():
    parts = []
    for prefix, value in CANARIES.values():
        parts.append(f"{prefix}{value}")
    return "\n".join(parts) + f"\n{MARKER}\n"


def _needles():
    return ["canary-pw-7f3a9c1e", "canary-key-41d2b8e5", "canary-uri-9c0e5a73", "glpat-canaryabcdefghijklmnop",
            "canarysignature123456", "MIIEcanaryprivatekeybody"]


class PromptCanaryTest(unittest.TestCase):
    def setUp(self):
        self.saved = (centinela.groq_llm, centinela.groq_llm_2, centinela.gemini_client, centinela.nvidia_llm,
                      centinela.openrouter_llm, dict(centinela.extra_llms))
        centinela.gemini_client = centinela.nvidia_llm = centinela.openrouter_llm = centinela.groq_llm_2 = None
        centinela.extra_llms.clear()
        centinela._tier_cooldown.clear()
        self.llm = mock.Mock()
        self.llm.invoke.return_value = mock.Mock(content="ok")
        centinela.groq_llm = self.llm
        self.addCleanup(self._restore)

    def _restore(self):
        (centinela.groq_llm, centinela.groq_llm_2, centinela.gemini_client, centinela.nvidia_llm,
         centinela.openrouter_llm, extras) = self.saved
        centinela.extra_llms.clear()
        centinela.extra_llms.update(extras)
        centinela._tier_cooldown.clear()

    def test_no_canary_reaches_the_provider_but_the_rest_of_the_prompt_does(self):
        with mock.patch.object(centinela, "_record_ai_usage"):
            centinela.call_ai_cascade("Analiza este fragmento:\n" + _secret_text())
        sent = self.llm.invoke.call_args[0][0]
        for needle in _needles():
            self.assertNotIn(needle, sent, f"el canario {needle!r} llegó al proveedor")
        self.assertIn(MARKER, sent, "el prompt no llegó entero: la prueba no demuestra nada")


class FindingCanaryTest(unittest.TestCase):
    def test_sast_findings_never_carry_the_secret_value(self):
        src = 'class C {\n  String password = "canary-java-pw-5d2e8b90a1";\n}\n'
        props = "jwt.secret=canary-jwt-literal-77e1c0a4\nspring.datasource.password=canary-db-pw-3b9f6e21\n"
        found = (sast.scan_sast_code("src/main/java/C.java", src)
                 + sast.scan_sast_code("src/main/resources/application.properties", props))
        secrets = [f for f in found if "SECRET" in f["cve_id"]]
        self.assertTrue(secrets, "el detector no encontró los secretos sembrados: la prueba no demuestra nada")
        for f in secrets:
            for field in ("description", "url_path"):
                for canary in ("canary-java-pw-5d2e8b90a1", "canary-jwt-literal-77e1c0a4", "canary-db-pw-3b9f6e21"):
                    self.assertNotIn(canary, str(f.get(field, "")), f"{f['cve_id']}.{field} expone el valor")
