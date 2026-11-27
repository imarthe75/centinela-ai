"""Vida y preparación separadas (rules/common/observability.md): /api/health/live no consulta nada; /api/health/ready revisa la base
y responde 503 si no está. Ambas son públicas, como /api/health, para que las use el health check del contenedor."""
import unittest
from contextlib import contextmanager
from unittest import mock

from fastapi.testclient import TestClient


class HealthLiveReadyTest(unittest.TestCase):
    def setUp(self):
        self._p = mock.patch.dict("os.environ", {"API_SERVICE_TOKEN": "t" * 40, "API_AUTH_MODE": "enforce"})
        self._p.start()
        from main import app
        self.c = TestClient(app)

    def tearDown(self):
        self._p.stop()

    def test_live_needs_no_token_and_no_database(self):
        @contextmanager
        def boom():
            raise AssertionError("liveness must not touch the database")
            yield
        with mock.patch("core.db_manager.get_db_cursor", boom):
            r = self.c.get("/api/health/live")
        self.assertEqual((r.status_code, r.json()["status"]), (200, "alive"))

    def test_ready_checks_the_database(self):
        r = self.c.get("/api/health/ready")
        self.assertEqual((r.status_code, r.json()["database"]), (200, "ok"))

    def test_ready_answers_503_when_the_database_is_down(self):
        @contextmanager
        def down():
            raise RuntimeError("connection refused")
            yield
        with mock.patch("core.db_manager.get_db_cursor", down):
            r = self.c.get("/api/health/ready")
        self.assertEqual((r.status_code, r.json()["status"]), (503, "not_ready"))


if __name__ == "__main__":
    unittest.main()
