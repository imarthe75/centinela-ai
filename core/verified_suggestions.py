"""
Verified GitLab inline suggestion generator (anti-fabricated-patch gate).

Inspired by Alibaba Open Code Review's `internal/suggestdiff/diff.go`, implemented natively in
Centinela on top of `core.patch_validator.validate_patch` (`git apply --check`).

Rule (AGENTS.md §1): an automated suggestion is NEVER emitted unless:
  1. `rel_path` stays strictly inside `repo_dir` (no path traversal).
  2. The real file line matches `expected_original` (when provided).
  3. The generated unified diff passes `git apply --check` against the checked-out MR repo.
If any verification fails, returns `None` and the finding remains manual-remediation only.
"""
from __future__ import annotations

import logging
import os
from typing import Any, Dict, Optional, Tuple

from core import patch_validator

logger = logging.getLogger(__name__)


def _safe_target_file(repo_dir: Optional[str], rel_path: str) -> Optional[str]:
    if not repo_dir or not rel_path or os.path.isabs(rel_path):
        return None
    norm = rel_path.replace("\\", "/").lstrip("./")
    if ".." in norm.split("/"):
        return None
    root_real = os.path.realpath(repo_dir)
    target_real = os.path.realpath(os.path.join(repo_dir, norm))
    if not (target_real == root_real or target_real.startswith(root_real + os.sep)):
        return None
    if not os.path.isfile(target_real):
        return None
    return target_real


def build_single_line_patch(
    repo_dir: Optional[str],
    rel_path: str,
    line: int,
    replacement: str,
    expected_original: Optional[str] = None,
) -> Tuple[Optional[str], Optional[str], str]:
    """Build and validate (via `git apply --check`) a unified diff replacing a single line.

    Returns `(patch, final_replacement_line, reason)`.
    """
    if line < 1 or not isinstance(replacement, str):
        return None, None, "invalid_args"
    if "\n" in replacement or "\r" in replacement:
        return None, None, "multiline_not_supported"
    if not replacement.strip():
        return None, None, "empty_replacement"

    target_real = _safe_target_file(repo_dir, rel_path)
    if not target_real:
        return None, None, "unsafe_or_missing_file"

    try:
        with open(target_real, "r", encoding="utf-8") as fh:
            raw_lines = fh.read().splitlines()
    except OSError as exc:
        logger.warning("verified_suggestions could not read %s: %s", target_real, exc)
        return None, None, "read_error"

    if line > len(raw_lines):
        return None, None, "line_out_of_range"

    orig_line = raw_lines[line - 1]
    if expected_original and orig_line.strip() != expected_original.strip():
        return None, None, "original_line_mismatch"

    # Preserve original leading indentation when the model returns an unindented snippet.
    leading_ws = orig_line[: len(orig_line) - len(orig_line.lstrip(" \t"))]
    if leading_ws and not replacement.startswith((" ", "\t")):
        new_line = leading_ws + replacement.strip()
    else:
        new_line = replacement.rstrip()

    if new_line == orig_line:
        return None, None, "no_change"

    norm_rel = rel_path.replace("\\", "/").lstrip("./")
    ctx_before_start = max(0, line - 3)
    ctx_after_end = min(len(raw_lines), line + 2)
    hunk_start = ctx_before_start + 1
    hunk_count = ctx_after_end - ctx_before_start

    hunk_lines = []
    for idx in range(ctx_before_start, ctx_after_end):
        if idx == line - 1:
            hunk_lines.append(f"-{orig_line}")
            hunk_lines.append(f"+{new_line}")
        else:
            hunk_lines.append(f" {raw_lines[idx]}")

    patch = (
        f"--- a/{norm_rel}\n"
        f"+++ b/{norm_rel}\n"
        f"@@ -{hunk_start},{hunk_count} +{hunk_start},{hunk_count} @@\n"
        + "\n".join(hunk_lines)
        + "\n"
    )
    ok, reason = patch_validator.validate_patch(repo_dir, patch)
    if not ok:
        return None, None, reason
    return patch, new_line, "ok"


def verify_gitlab_suggestion(
    repo_dir: Optional[str],
    rel_path: str,
    line: int,
    replacement: str,
    expected_original: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Return a GitLab-ready suggestion dict iff the patch passes `git apply --check`."""
    patch, new_line, reason = build_single_line_patch(
        repo_dir=repo_dir,
        rel_path=rel_path,
        line=line,
        replacement=replacement,
        expected_original=expected_original,
    )
    if not patch or new_line is None:
        logger.debug("Suggestion rejected for %s:%s (%s)", rel_path, line, reason)
        return None
    return {
        "replacement": new_line,
        "patch": patch,
        "gitlab_block": f"```suggestion:-0+0\n{new_line}\n```",
        "verified": True,
    }
