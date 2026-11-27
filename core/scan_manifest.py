"""
Resumable scan manifest and cross-run comparison for Centinela multi-repository fleet audits.

Inspired by Alibaba Open Code Review's session manifest/resume/compare pattern, implemented natively
in Centinela with atomic file persistence (`tempfile` + `os.replace`) so long GitLab fleet sweeps
can resume cleanly after timeouts, rate limits, or process restarts without re-scanning completed
repositories or corrupting state.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
VALID_STATUSES = {"pending", "running", "done", "failed", "skipped"}
SCHEMA_VERSION = "1.0"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_manifest_dir() -> Path:
    env_dir = os.getenv("CENTINELA_MANIFEST_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return Path(__file__).resolve().parent.parent / "data" / "scan_manifests"


def _validate_run_id(run_id: str) -> str:
    cleaned = (run_id or "").strip()
    if not _RUN_ID_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid run_id '{run_id}': must match {_RUN_ID_RE.pattern}")
    return cleaned


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


class ScanManifest:
    """Atomic, resumable manifest tracking per-target scan progress for a fleet audit run."""

    def __init__(self, path: Path, data: Dict[str, Any]) -> None:
        self.path = path
        self.data = data

    @classmethod
    def create(
        cls,
        run_id: str,
        instance: str,
        targets: Iterable[str],
        manifest_dir: Optional[Union[str, Path]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> "ScanManifest":
        """Create and atomically persist a new scan manifest with all targets initialized as `pending`."""
        valid_id = _validate_run_id(run_id)
        base_dir = Path(manifest_dir) if manifest_dir is not None else default_manifest_dir()
        path = base_dir / f"{valid_id}.json"

        ordered_targets: List[str] = []
        seen = set()
        for t in targets:
            name = str(t).strip()
            if name and name not in seen:
                seen.add(name)
                ordered_targets.append(name)

        now = _utc_now()
        data: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "run_id": valid_id,
            "instance": str(instance).strip() or "default",
            "created_at": now,
            "updated_at": now,
            "metadata": dict(metadata or {}),
            "target_order": ordered_targets,
            "targets": {
                t: {
                    "status": "pending",
                    "commit_sha": "",
                    "findings_count": 0,
                    "by_severity": {},
                    "duration_s": None,
                    "error": "",
                    "reason": "",
                    "updated_at": now,
                }
                for t in ordered_targets
            },
        }
        manifest = cls(path=path, data=data)
        manifest.save()
        return manifest

    @classmethod
    def load(cls, path: Union[str, Path]) -> "ScanManifest":
        """Load an existing scan manifest from disk."""
        p = Path(path)
        raw = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or "targets" not in raw or "run_id" not in raw:
            raise ValueError(f"Malformed scan manifest at {p}")
        return cls(path=p, data=raw)

    def save(self) -> None:
        self.data["updated_at"] = _utc_now()
        _atomic_write_json(self.path, self.data)

    def _entry(self, target: str) -> Dict[str, Any]:
        key = str(target).strip()
        if not key:
            raise ValueError("Target name must be non-empty")
        targets = self.data.setdefault("targets", {})
        if key not in targets:
            self.data.setdefault("target_order", []).append(key)
            targets[key] = {
                "status": "pending",
                "commit_sha": "",
                "findings_count": 0,
                "by_severity": {},
                "duration_s": None,
                "error": "",
                "reason": "",
                "updated_at": _utc_now(),
            }
        return targets[key]

    def mark_running(self, target: str) -> None:
        entry = self._entry(target)
        entry["status"] = "running"
        entry["error"] = ""
        entry["reason"] = ""
        entry["updated_at"] = _utc_now()
        self.save()

    def mark_done(
        self,
        target: str,
        *,
        commit_sha: str = "",
        findings_count: int = 0,
        by_severity: Optional[Dict[str, int]] = None,
        duration_s: Optional[float] = None,
    ) -> None:
        entry = self._entry(target)
        entry["status"] = "done"
        entry["commit_sha"] = str(commit_sha or "").strip()
        entry["findings_count"] = max(0, int(findings_count))
        entry["by_severity"] = {
            str(k).upper(): int(v) for k, v in (by_severity or {}).items() if int(v) > 0
        }
        entry["duration_s"] = round(float(duration_s), 3) if duration_s is not None else None
        entry["error"] = ""
        entry["reason"] = ""
        entry["updated_at"] = _utc_now()
        self.save()

    def mark_failed(self, target: str, error: str, *, duration_s: Optional[float] = None) -> None:
        entry = self._entry(target)
        entry["status"] = "failed"
        entry["error"] = str(error or "unknown error").strip()[:1000]
        entry["duration_s"] = round(float(duration_s), 3) if duration_s is not None else None
        entry["updated_at"] = _utc_now()
        self.save()

    def mark_skipped(self, target: str, reason: str = "") -> None:
        entry = self._entry(target)
        entry["status"] = "skipped"
        entry["reason"] = str(reason or "").strip()[:500]
        entry["error"] = ""
        entry["updated_at"] = _utc_now()
        self.save()

    def pending_targets(self, *, include_failed: bool = True, include_interrupted: bool = True) -> List[str]:
        """Return targets that still need scanning on a resumed run, preserving original order."""
        retry_states = {"pending"}
        if include_failed:
            retry_states.add("failed")
        if include_interrupted:
            retry_states.add("running")

        order = self.data.get("target_order") or list(self.data.get("targets", {}).keys())
        targets = self.data.get("targets", {})
        return [t for t in order if targets.get(t, {}).get("status") in retry_states]

    def summary(self) -> Dict[str, Any]:
        counts = {s: 0 for s in sorted(VALID_STATUSES)}
        total_findings = 0
        by_severity: Dict[str, int] = {}
        targets = self.data.get("targets", {})

        for entry in targets.values():
            st = entry.get("status", "pending")
            counts[st] = counts.get(st, 0) + 1
            if st == "done":
                total_findings += int(entry.get("findings_count") or 0)
                for sev, val in (entry.get("by_severity") or {}).items():
                    by_severity[sev] = by_severity.get(sev, 0) + int(val)

        total = len(targets)
        terminal = counts["done"] + counts["skipped"]
        completion_pct = round((terminal / total) * 100.0, 2) if total else 100.0
        return {
            "run_id": self.data.get("run_id"),
            "instance": self.data.get("instance"),
            "total": total,
            "counts": counts,
            "total_findings": total_findings,
            "by_severity": by_severity,
            "completion_pct": completion_pct,
            "completed": total > 0 and counts["pending"] == 0 and counts["running"] == 0 and counts["failed"] == 0,
        }


def _as_dict(manifest: Union[ScanManifest, Dict[str, Any]]) -> Dict[str, Any]:
    return manifest.data if isinstance(manifest, ScanManifest) else manifest


def compare_manifests(
    older: Union[ScanManifest, Dict[str, Any]],
    newer: Union[ScanManifest, Dict[str, Any]],
) -> Dict[str, Any]:
    """Compare two fleet scan manifests and report target-level regressions, improvements, and coverage deltas."""
    old_data = _as_dict(older)
    new_data = _as_dict(newer)
    old_targets = old_data.get("targets", {})
    new_targets = new_data.get("targets", {})

    old_keys = set(old_targets.keys())
    new_keys = set(new_targets.keys())
    common = sorted(old_keys & new_keys)

    improved: List[str] = []
    regressed: List[str] = []
    unchanged: List[str] = []
    newly_failed: List[str] = []
    recovered: List[str] = []
    per_target: Dict[str, Dict[str, Any]] = {}
    delta_findings = 0

    for target in common:
        o = old_targets[target]
        n = new_targets[target]
        o_st, n_st = o.get("status"), n.get("status")
        o_cnt = int(o.get("findings_count") or 0)
        n_cnt = int(n.get("findings_count") or 0)
        diff = n_cnt - o_cnt

        per_target[target] = {
            "old_status": o_st,
            "new_status": n_st,
            "old_findings": o_cnt,
            "new_findings": n_cnt,
            "delta_findings": diff,
            "commit_changed": bool(o.get("commit_sha") and n.get("commit_sha") and o.get("commit_sha") != n.get("commit_sha")),
        }

        if o_st == "failed" and n_st == "done":
            recovered.append(target)
        elif o_st != "failed" and n_st == "failed":
            newly_failed.append(target)

        if o_st == "done" and n_st == "done":
            delta_findings += diff
            if diff < 0:
                improved.append(target)
            elif diff > 0:
                regressed.append(target)
            else:
                unchanged.append(target)

    return {
        "older_run_id": old_data.get("run_id"),
        "newer_run_id": new_data.get("run_id"),
        "added_targets": sorted(new_keys - old_keys),
        "removed_targets": sorted(old_keys - new_keys),
        "improved": improved,
        "regressed": regressed,
        "unchanged": unchanged,
        "newly_failed": newly_failed,
        "recovered": recovered,
        "delta_findings": delta_findings,
        "per_target": per_target,
    }
