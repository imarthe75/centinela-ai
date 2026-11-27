"""Unit tests for core.verified_suggestions (real `git apply --check` validation)."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from core.verified_suggestions import verify_gitlab_suggestion


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@t",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@t",
        },
    )


class TestVerifiedSuggestions(unittest.TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp(prefix="centinela-sugg-"))
        src = self.repo / "src" / "OrdenController.java"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text(
            "public class OrdenController {\n"
            "    public boolean isAdmin(String role) {\n"
            "        return role == \"ADMIN\";\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        _git(self.repo, "init", "-q")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-qm", "init")

    def tearDown(self):
        shutil.rmtree(self.repo, ignore_errors=True)

    def test_valid_single_line_suggestion_passes_git_apply_check(self):
        res = verify_gitlab_suggestion(
            str(self.repo),
            "src/OrdenController.java",
            3,
            'return "ADMIN".equals(role);',
            expected_original='return role == "ADMIN";',
        )
        self.assertIsNotNone(res)
        self.assertTrue(res["verified"])
        self.assertEqual(res["replacement"], '        return "ADMIN".equals(role);')
        self.assertIn("```suggestion:-0+0", res["gitlab_block"])
        self.assertIn('        return "ADMIN".equals(role);', res["gitlab_block"])

    def test_mismatched_original_or_traversal_or_noop_is_rejected(self):
        # Invented original code must be rejected (anti-fabricated-patch rule).
        self.assertIsNone(
            verify_gitlab_suggestion(
                str(self.repo),
                "src/OrdenController.java",
                3,
                'return "ADMIN".equals(role);',
                expected_original="invented_var == 123;",
            )
        )
        # Path traversal rejected.
        self.assertIsNone(
            verify_gitlab_suggestion(str(self.repo), "../etc/passwd", 1, "root:x:0:0")
        )
        # No-op replacement rejected.
        self.assertIsNone(
            verify_gitlab_suggestion(
                str(self.repo),
                "src/OrdenController.java",
                3,
                'return role == "ADMIN";',
            )
        )


if __name__ == "__main__":
    unittest.main()
