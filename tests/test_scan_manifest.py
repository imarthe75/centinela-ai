"""Unit & integration tests for core.scan_manifest, GitLabIntegrator resume flow, and scan_manifest_cli."""
import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from auditors.gitlab_integration import GitLabIntegrator
from core.scan_manifest import ScanManifest, compare_manifests
from scripts import scan_manifest_cli


class TestScanManifest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="centinela-manifest-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_create_resume_and_atomic_persistence(self):
        manifest = ScanManifest.create(
            run_id="fleet-2026-11-26",
            instance="gitlab-prod",
            targets=["grp/repo-a", "grp/repo-b", "grp/repo-c", "grp/repo-d", "grp/repo-a"],
            manifest_dir=self.tmp,
            metadata={"trigger": "scheduled"},
        )
        self.assertTrue(manifest.path.is_file())
        self.assertEqual(len(manifest.pending_targets()), 4)

        manifest.mark_running("grp/repo-a")
        manifest.mark_done(
            "grp/repo-a",
            commit_sha="aaa111",
            findings_count=3,
            by_severity={"HIGH": 1, "MEDIUM": 2},
            duration_s=12.4,
        )
        manifest.mark_running("grp/repo-b")
        manifest.mark_failed("grp/repo-b", "git clone timeout", duration_s=180.0)
        manifest.mark_running("grp/repo-c")  # simulated crash while running
        manifest.mark_skipped("grp/repo-d", "archived repository")

        # Reload from disk and verify resume queue skips done & skipped, keeps failed & interrupted.
        reloaded = ScanManifest.load(manifest.path)
        self.assertEqual(reloaded.pending_targets(), ["grp/repo-b", "grp/repo-c"])
        self.assertEqual(reloaded.pending_targets(include_failed=False), ["grp/repo-c"])
        self.assertEqual(reloaded.pending_targets(include_interrupted=False), ["grp/repo-b"])

        summary = reloaded.summary()
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["counts"]["done"], 1)
        self.assertEqual(summary["counts"]["failed"], 1)
        self.assertEqual(summary["counts"]["running"], 1)
        self.assertEqual(summary["counts"]["skipped"], 1)
        self.assertEqual(summary["total_findings"], 3)
        self.assertEqual(summary["by_severity"], {"HIGH": 1, "MEDIUM": 2})
        self.assertFalse(summary["completed"])

        # Complete remaining targets and verify completed=True.
        reloaded.mark_done("grp/repo-b", commit_sha="bbb222", findings_count=0)
        reloaded.mark_done("grp/repo-c", commit_sha="ccc333", findings_count=1, by_severity={"LOW": 1})
        self.assertEqual(reloaded.pending_targets(), [])
        self.assertTrue(reloaded.summary()["completed"])
        self.assertEqual(reloaded.summary()["completion_pct"], 100.0)

    def test_rejects_invalid_run_id_path_traversal(self):
        with self.assertRaises(ValueError):
            ScanManifest.create("../escape", "default", ["grp/a"], manifest_dir=self.tmp)
        with self.assertRaises(ValueError):
            ScanManifest.create("bad/id", "default", ["grp/a"], manifest_dir=self.tmp)

    def test_compare_manifests_detects_improvements_regressions_and_recoveries(self):
        m1 = ScanManifest.create("run-1", "default", ["a", "b", "c", "d", "old-only"], manifest_dir=self.tmp)
        m1.mark_done("a", commit_sha="111", findings_count=5)
        m1.mark_done("b", commit_sha="222", findings_count=2)
        m1.mark_done("c", commit_sha="333", findings_count=4)
        m1.mark_failed("d", "network error")
        m1.mark_done("old-only", commit_sha="999", findings_count=1)

        m2 = ScanManifest.create("run-2", "default", ["a", "b", "c", "d", "new-only"], manifest_dir=self.tmp)
        m2.mark_done("a", commit_sha="112", findings_count=2)  # improved (-3)
        m2.mark_done("b", commit_sha="223", findings_count=5)  # regressed (+3)
        m2.mark_done("c", commit_sha="333", findings_count=4)  # unchanged (0)
        m2.mark_done("d", commit_sha="444", findings_count=0)  # recovered
        m2.mark_done("new-only", commit_sha="555", findings_count=0)

        diff = compare_manifests(m1, m2)
        self.assertEqual(diff["improved"], ["a"])
        self.assertEqual(diff["regressed"], ["b"])
        self.assertEqual(diff["unchanged"], ["c"])
        self.assertEqual(diff["recovered"], ["d"])
        self.assertEqual(diff["newly_failed"], [])
        self.assertEqual(diff["added_targets"], ["new-only"])
        self.assertEqual(diff["removed_targets"], ["old-only"])
        self.assertEqual(diff["delta_findings"], 0)
        self.assertTrue(diff["per_target"]["a"]["commit_changed"])
        self.assertFalse(diff["per_target"]["c"]["commit_changed"])

    def test_gitlab_integrator_scan_all_projects_persists_and_resumes(self):
        projects = [
            {"id": 1, "path_with_namespace": "grp/app-ok", "web_url": "http://gl/grp/app-ok"},
            {"id": 2, "path_with_namespace": "grp/app-flaky", "web_url": "http://gl/grp/app-flaky"},
            {"id": 3, "path_with_namespace": "grp/app-empty", "web_url": "http://gl/grp/app-empty"},
        ]
        integ = GitLabIntegrator(gitlab_url="http://127.0.0.1:9999", token="tok")
        calls_run1 = []

        def fake_scan_run1(proj):
            name = proj["path_with_namespace"]
            calls_run1.append(name)
            if name == "grp/app-ok":
                return {"status": "success", "project_id": 1, "asset_id": "a1", "path_with_namespace": name,
                        "branch": "main", "total_vulnerabilities": 2}
            if name == "grp/app-flaky":
                return {"status": "error", "reason": "clone timeout"}
            return {"status": "skipped", "reason": "empty_repo"}

        with mock.patch.object(integ, "fetch_projects", return_value=projects), \
             mock.patch.object(integ, "scan_single_project", side_effect=fake_scan_run1), \
             mock.patch("core.gitlab_instances.scan_exclusions", return_value=set()):
            res1 = integ.scan_all_projects(run_id="fleet-test-1", manifest_dir=str(self.tmp))

        self.assertEqual(calls_run1, ["grp/app-ok", "grp/app-flaky", "grp/app-empty"])
        self.assertEqual(res1["scanned_projects"], 1)
        self.assertEqual(res1["failed_projects"], 1)
        self.assertFalse(res1["resumed"])
        self.assertFalse(res1["manifest_summary"]["completed"])
        manifest_path = res1["manifest_path"]
        self.assertTrue(Path(manifest_path).is_file())

        # Resume: ONLY grp/app-flaky must be re-scanned; app-ok (done) and app-empty (skipped) are bypassed.
        calls_run2 = []

        def fake_scan_run2(proj):
            name = proj["path_with_namespace"]
            calls_run2.append(name)
            return {"status": "success", "project_id": 2, "asset_id": "a2", "path_with_namespace": name,
                    "branch": "main", "total_vulnerabilities": 1}

        with mock.patch.object(integ, "fetch_projects", return_value=projects), \
             mock.patch.object(integ, "scan_single_project", side_effect=fake_scan_run2), \
             mock.patch("core.gitlab_instances.scan_exclusions", return_value=set()):
            res2 = integ.scan_all_projects(resume_manifest=manifest_path)

        self.assertEqual(calls_run2, ["grp/app-flaky"])
        self.assertTrue(res2["resumed"])
        self.assertEqual(res2["skipped_resumed"], 2)
        self.assertEqual(res2["scanned_projects"], 1)
        self.assertTrue(res2["manifest_summary"]["completed"])

    def test_scan_manifest_cli_status_pending_compare(self):
        m1 = ScanManifest.create("cli-1", "primary", ["grp/a", "grp/b"], manifest_dir=self.tmp)
        m1.mark_done("grp/a", findings_count=4)
        m1.mark_failed("grp/b", "timeout")

        m2 = ScanManifest.create("cli-2", "primary", ["grp/a", "grp/b"], manifest_dir=self.tmp)
        m2.mark_done("grp/a", findings_count=1)
        m2.mark_done("grp/b", findings_count=0)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = scan_manifest_cli.main(["status", str(m1.path)])
        self.assertEqual(rc, 0)
        st = json.loads(buf.getvalue())
        self.assertEqual(st["pending_count"], 1)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = scan_manifest_cli.main(["pending", str(m1.path)])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["pending"], ["grp/b"])

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = scan_manifest_cli.main(["compare", str(m1.path), str(m2.path)])
        self.assertEqual(rc, 0)
        cmp_out = json.loads(buf.getvalue())
        self.assertEqual(cmp_out["improved"], ["grp/a"])
        self.assertEqual(cmp_out["recovered"], ["grp/b"])


class TestScanManifestApiRoutes(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="centinela-manifest-api-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_get_and_compare_routes_enforce_validation_and_return_data(self):
        from fastapi import HTTPException
        from api.routers import gitlab as gitlab_router

        m1 = ScanManifest.create("api-run-1", "primary", ["grp/a", "grp/b"], manifest_dir=self.tmp)
        m1.mark_done("grp/a", findings_count=3)
        m1.mark_failed("grp/b", "timeout")

        m2 = ScanManifest.create("api-run-2", "primary", ["grp/a", "grp/b"], manifest_dir=self.tmp)
        m2.mark_done("grp/a", findings_count=1)
        m2.mark_done("grp/b", findings_count=0)

        with mock.patch.dict("os.environ", {"CENTINELA_MANIFEST_DIR": str(self.tmp)}):
            res = gitlab_router.get_gitlab_scan_manifest("api-run-1")
            self.assertEqual(res["summary"]["counts"]["done"], 1)
            self.assertEqual(res["pending_targets"], ["grp/b"])

            cmp_res = gitlab_router.compare_gitlab_scan_manifests("api-run-1", "api-run-2")
            self.assertEqual(cmp_res["improved"], ["grp/a"])
            self.assertEqual(cmp_res["recovered"], ["grp/b"])

            with self.assertRaises(HTTPException) as ctx400:
                gitlab_router.get_gitlab_scan_manifest("../etc/passwd")
            self.assertEqual(ctx400.exception.status_code, 400)

            with self.assertRaises(HTTPException) as ctx404:
                gitlab_router.get_gitlab_scan_manifest("missing-run")
            self.assertEqual(ctx404.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()
