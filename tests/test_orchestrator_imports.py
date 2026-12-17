"""The orchestrator image (centinela-ai) has no starlette/fastapi: the modules on its correlation path must import without them.

Regression 2026-12-10: core/finding_rag.py imported core/access_scope.py, whose module-level `from starlette.requests import
HTTPConnection` made EVERY correlation fail with "No module named 'starlette'" for six hours (the same rows re-analysed in a loop).
The backend image has both packages, so only a check that hides them catches it.
"""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Modules the correlation loop in centinela.py imports (directly or lazily inside correlate_vulnerability).
ORCHESTRATOR_MODULES = [
    "core.access_scope", "core.finding_rag", "core.ai_verdict_cache", "core.ai_schemas", "core.ai_verification",
    "core.ai_call_context", "core.ai_cascade_runtime", "core.ai_data_policy", "core.prompt_guard", "core.prompt_redaction",
    "core.code_context", "core.repo_facts", "core.patch_validator", "core.deduplication_engine", "remediation.heuristics",
]

_BLOCKER = """
import importlib.abc, sys
class _Block(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name.split('.')[0] in ('starlette', 'fastapi'):
            raise ModuleNotFoundError(f"No module named '{name}' (hidden: the orchestrator image does not have it)")
        return None
sys.meta_path.insert(0, _Block())
import importlib
for m in sys.argv[1:]:
    importlib.import_module(m)
print('OK')
"""


class OrchestratorImportsTest(unittest.TestCase):
    def test_correlation_path_imports_without_starlette_or_fastapi(self):
        env = dict(os.environ, PYTHONPATH=os.pathsep.join([ROOT, os.environ.get("PYTHONPATH", "")]))
        r = subprocess.run([sys.executable, "-c", _BLOCKER, *ORCHESTRATOR_MODULES], cwd=ROOT, env=env,
                           capture_output=True, text=True, timeout=120)
        self.assertIn("OK", r.stdout, msg=f"stdout={r.stdout[-800:]}\nstderr={r.stderr[-1500:]}")


if __name__ == "__main__":
    unittest.main()


class RouterDependencyStillResolvesTest(unittest.TestCase):
    """The other half of the 2026-12-10 fix: hiding the import behind TYPE_CHECKING made FastAPI read `request` of
    enforce_request_scope (a dependency of every router) as a QUERY parameter -> 422 on every route of the backend."""

    def test_enforce_request_scope_takes_the_connection_not_a_query_param(self):
        from fastapi import Depends, FastAPI
        from fastapi.testclient import TestClient

        from core import access_scope
        app = FastAPI()

        @app.get("/probe", dependencies=[Depends(access_scope.enforce_request_scope)])
        def probe():
            return {"ok": True}

        r = TestClient(app).get("/probe")
        self.assertNotEqual(r.status_code, 422, r.text)
