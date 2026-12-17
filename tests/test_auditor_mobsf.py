"""Pruebas del analizador estático de binarios móviles MobSF (auditors/auditor_mobsf.py)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

from auditors import auditor_mobsf


class AuditorMobSFTest(unittest.TestCase):
    def test_rejects_invalid_extension_corrupt_zip_and_ssrf_host(self):
        with tempfile.NamedTemporaryFile(suffix=".txt") as bad_ext:
            bad_ext.write(b"abc")
            bad_ext.flush()
            with self.assertRaises(auditor_mobsf.MobSFRejected):
                auditor_mobsf.validate_mobile_binary(bad_ext.name, "app.txt")

        with tempfile.NamedTemporaryFile(suffix=".apk") as bad_zip:
            bad_zip.write(b"not-a-zip")
            bad_zip.flush()
            with self.assertRaises(auditor_mobsf.MobSFRejected):
                auditor_mobsf.validate_mobile_binary(bad_zip.name, "app.apk")

        with patch.dict(os.environ, {"MOBSF_API_KEY": "", "MOBSF_URL": "http://centinela-mobsf:8000"}):
            with self.assertRaises(auditor_mobsf.MobSFUnavailable):
                auditor_mobsf.mobsf_config()

        with patch.dict(os.environ, {"MOBSF_API_KEY": "k", "MOBSF_URL": "http://169.254.169.254:8000", "MOBSF_ALLOWED_HOSTS": ""}):
            with self.assertRaises(auditor_mobsf.MobSFUnavailable):
                auditor_mobsf.mobsf_config()

    def test_normalizes_android_and_ios_mobsf_sections(self):
        report = {
            "manifest_analysis": {
                "manifest_findings": [
                    {"severity": "high", "name": "exported_activity", "title": "Exported Activity", "description": "Sin permiso"},
                    {"severity": "info", "name": "ok", "title": "Info only"},
                ]
            },
            "code_analysis": {
                "findings": {
                    "android_insecure_random": {
                        "metadata": {"severity": "warning", "description": "Uso de Random inseguro"},
                        "files": {"com/app/Auth.java": "12"},
                    }
                }
            },
            "certificate_analysis": {
                "certificate_findings": [["high", "Debug certificate", "APK firmado con debug keystore"]]
            },
            "network_security": {
                "network_findings": [{"severity": "high", "scope": ["*"], "description": "Permite HTTP claro"}]
            },
            "ats_analysis": {
                "ats_findings": [{"severity": "high", "issue": "NSAllowsArbitraryLoads", "description": "ATS desactivado"}]
            },
            "binary_analysis": {
                "findings": {
                    "stack_canary": {"severity": "high", "description": "Sin stack protector"}
                }
            },
        }
        findings = auditor_mobsf.normalize_mobsf_report(report, "demo.apk")
        self.assertEqual(
            {f["cve_id"] for f in findings},
            {"MOBSF-MANIFEST", "MOBSF-CODE", "MOBSF-CERT", "MOBSF-NETWORK", "MOBSF-IOS-ATS", "MOBSF-BINARY"},
        )

    def test_real_http_flow_against_local_mobsf_contract_server(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_GET(self):
                if self.path.startswith("/api/v1/scans"):
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"content": []}')
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                self.send_response(200)
                self.end_headers()
                if self.path == "/api/v1/upload":
                    self.wfile.write(json.dumps({"hash": "deadbeef1234", "scan_type": "apk", "file_name": "app.apk"}).encode())
                elif self.path == "/api/v1/scan":
                    self.wfile.write(json.dumps({"status": "ok"}).encode())
                elif self.path == "/api/v1/report_json":
                    self.wfile.write(json.dumps({"manifest_analysis": {"manifest_findings": [{"severity": "high", "title": "Debuggable APK"}]}}).encode())
                else:
                    self.wfile.write(b"{}")

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            with tempfile.NamedTemporaryFile(suffix=".apk") as apk:
                with zipfile.ZipFile(apk.name, "w") as zf:
                    zf.writestr("AndroidManifest.xml", "<manifest />")
                with patch.dict(os.environ, {"MOBSF_URL": url, "MOBSF_API_KEY": "test-key"}):
                    h = auditor_mobsf.check_mobsf_health(timeout=2.0)
                    self.assertTrue(h["online"], h)
                    up = auditor_mobsf.upload_binary(url, "test-key", apk.name, "app.apk")
                    self.assertEqual(up["hash"], "deadbeef1234")
                    auditor_mobsf.trigger_static_scan(url, "test-key", up)
                    rep = auditor_mobsf.fetch_report_json(url, "test-key", up["hash"])
                    norm = auditor_mobsf.normalize_mobsf_report(rep, "app.apk")
                    self.assertEqual(len(norm), 1)
                    self.assertEqual(norm[0]["cve_id"], "MOBSF-MANIFEST")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
