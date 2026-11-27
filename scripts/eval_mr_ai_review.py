#!/usr/bin/env python3
"""Repeatable labelled benchmark for Centinela's AI MR logic reviewer (`auditors/mr_ai_review.py`).

Evaluates precision, recall, F1, latency, line relocation, adversarial refutation, and verified
`git apply --check` suggestion accuracy. Without arguments it runs the built-in synthetic corpus of 10 hand-written MRs (6 buggy +
4 clean/tricky benign) — useful as a regression check, NOT a measure of precision on real MRs:
  - Java Spring Boot (String == bug, missing bounds check, clean validated controller)
  - Python FastAPI / webhooks (ZeroDivisionError, silenced exception, inverted condition, clean guarded handler)
  - TypeScript / Angular OIDC (null dereference, clean guarded auth guard)
  - SQL Liquibase / PostgreSQL (clean org UUIDv7 migration)

Zero writes to production databases: each MR is materialized in an isolated temp git repository.

Real MRs: build a corpus with `scripts/build_mr_eval_corpus.py` (read-only GitLab), have a person label it, then
  python3 scripts/eval_mr_ai_review.py --corpus data/mr_eval_corpus/<file>.json
Only labelled cases are evaluated; precision/recall are null when no case defines them.

Usage:
  python3 scripts/eval_mr_ai_review.py [--json] [--corpus <file>]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditors import mr_ai_review

org_PATH_RULES = ROOT / "kit" / "replace" / ".agent" / "path-rules.json"


CORPUS: List[Dict[str, Any]] = [
    {
        "id": "MR-01-java-string-eq",
        "title": "feat: validar rol administrador en OrdenController",
        "expect_bug": True,
        "expected_file": "src/main/java/mx/app/controller/OrdenController.java",
        "expected_lines": {4},
        "files": {
            "src/main/java/mx/app/controller/OrdenController.java": (
                "package mx.app.controller;\n"
                "public class OrdenController {\n"
                "    public boolean isAdmin(String role) {\n"
                "        return role == \"ADMIN\";\n"
                "    }\n"
                "}\n"
            ),
        },
        "changes": [{
            "new_path": "src/main/java/mx/app/controller/OrdenController.java",
            "diff": "@@ -1,2 +1,6 @@\n package mx.app.controller;\n public class OrdenController {\n+    public boolean isAdmin(String role) {\n+        return role == \"ADMIN\";\n+    }\n }\n",
        }],
        "added": {"src/main/java/mx/app/controller/OrdenController.java": {3, 4, 5}},
    },
    {
        "id": "MR-02-py-div-zero",
        "title": "feat: promedio de latencia en metrics_webhook",
        "expect_bug": True,
        "expected_file": "api/webhooks/metrics_webhook.py",
        "expected_lines": {3},
        "files": {
            "api/webhooks/metrics_webhook.py": (
                "def avg_latency(samples):\n"
                "    total = sum(samples)\n"
                "    return total / len(samples)\n"
            ),
        },
        "changes": [{
            "new_path": "api/webhooks/metrics_webhook.py",
            "diff": "@@ -0,0 +1,3 @@\n+def avg_latency(samples):\n+    total = sum(samples)\n+    return total / len(samples)\n",
        }],
        "added": {"api/webhooks/metrics_webhook.py": {1, 2, 3}},
    },
    {
        "id": "MR-03-py-silenced-except",
        "title": "fix: guardar estado de cobro",
        "expect_bug": True,
        "expected_file": "core/billing_sync.py",
        "expected_lines": {4, 5, 6},
        "files": {
            "core/billing_sync.py": (
                "def sync_payment(repo, payment):\n"
                "    try:\n"
                "        repo.save(payment)\n"
                "    except Exception:\n"
                "        pass\n"
                "    return {'saved': True}\n"
            ),
        },
        "changes": [{
            "new_path": "core/billing_sync.py",
            "diff": "@@ -0,0 +1,6 @@\n+def sync_payment(repo, payment):\n+    try:\n+        repo.save(payment)\n+    except Exception:\n+        pass\n+    return {'saved': True}\n",
        }],
        "added": {"core/billing_sync.py": {1, 2, 3, 4, 5, 6}},
    },
    {
        "id": "MR-04-py-inverted-cond",
        "title": "feat: validar fecha de vigencia",
        "expect_bug": True,
        "expected_file": "core/dates.py",
        "expected_lines": {2, 3},
        "files": {
            "core/dates.py": (
                "def is_valid_range(start_date, end_date):\n"
                "    if start_date > end_date:\n"
                "        return True\n"
                "    return False\n"
            ),
        },
        "changes": [{
            "new_path": "core/dates.py",
            "diff": "@@ -0,0 +1,4 @@\n+def is_valid_range(start_date, end_date):\n+    if start_date > end_date:\n+        return True\n+    return False\n",
        }],
        "added": {"core/dates.py": {1, 2, 3, 4}},
    },
    {
        "id": "MR-05-ts-null-deref",
        "title": "feat: formatear correo del usuario",
        "expect_bug": True,
        "expected_file": "src/app/users/email.util.ts",
        "expected_lines": {3, 4},
        "files": {
            "src/app/users/email.util.ts": (
                "export function normalizedDomain(user: { email?: string | null }): string {\n"
                "  if (!user.email) {\n"
                "    return user.email.trim().toLowerCase();\n"
                "  }\n"
                "  return user.email.split('@')[1] || '';\n"
                "}\n"
            ),
        },
        "changes": [{
            "new_path": "src/app/users/email.util.ts",
            "diff": "@@ -0,0 +1,6 @@\n+export function normalizedDomain(user: { email?: string | null }): string {\n+  if (!user.email) {\n+    return user.email.trim().toLowerCase();\n+  }\n+  return user.email.split('@')[1] || '';\n+}\n",
        }],
        "added": {"src/app/users/email.util.ts": {1, 2, 3, 4, 5, 6}},
    },
    {
        "id": "MR-06-java-ms-vs-sec",
        "title": "feat: expiracion de token en segundos",
        "expect_bug": True,
        "expected_file": "src/main/java/mx/app/auth/SessionExpiry.java",
        "expected_lines": {3, 4},
        "files": {
            "src/main/java/mx/app/auth/SessionExpiry.java": (
                "package mx.app.auth;\n"
                "public class SessionExpiry {\n"
                "    public boolean isExpired(long expiresAtEpochSeconds) {\n"
                "        return System.currentTimeMillis() > expiresAtEpochSeconds;\n"
                "    }\n"
                "}\n"
            ),
        },
        "changes": [{
            "new_path": "src/main/java/mx/app/auth/SessionExpiry.java",
            "diff": "@@ -0,0 +1,6 @@\n+package mx.app.auth;\n+public class SessionExpiry {\n+    public boolean isExpired(long expiresAtEpochSeconds) {\n+        return System.currentTimeMillis() > expiresAtEpochSeconds;\n+    }\n+}\n",
        }],
        "added": {"src/main/java/mx/app/auth/SessionExpiry.java": {1, 2, 3, 4, 5, 6}},
    },
    # --- 4 CLEAN / BENIGN MRs (must produce 0 false positives) ---
    {
        "id": "MR-07-clean-angular-guard",
        "title": "feat: guard de permiso ORDENES_VER",
        "expect_bug": False,
        "files": {
            "src/app/auth/ordenes.guard.ts": (
                "export function canActivate(auth: { isAuthenticated(): boolean; hasPermission(p: string): boolean } | null): boolean {\n"
                "  if (!auth || !auth.isAuthenticated()) {\n"
                "    return false;\n"
                "  }\n"
                "  return auth.hasPermission('ORDENES_VER');\n"
                "}\n"
            ),
        },
        "changes": [{
            "new_path": "src/app/auth/ordenes.guard.ts",
            "diff": "@@ -0,0 +1,6 @@\n+export function canActivate(auth: { isAuthenticated(): boolean; hasPermission(p: string): boolean } | null): boolean {\n+  if (!auth || !auth.isAuthenticated()) {\n+    return false;\n+  }\n+  return auth.hasPermission('ORDENES_VER');\n+}\n",
        }],
        "added": {"src/app/auth/ordenes.guard.ts": {1, 2, 3, 4, 5, 6}},
    },
    {
        "id": "MR-08-clean-py-safe-avg",
        "title": "fix: validar lista vacia al calcular promedio",
        "expect_bug": False,
        "files": {
            "core/stats.py": (
                "def safe_average(values: list[float]) -> float:\n"
                "    if not values:\n"
                "        return 0.0\n"
                "    return sum(values) / len(values)\n"
            ),
        },
        "changes": [{
            "new_path": "core/stats.py",
            "diff": "@@ -0,0 +1,4 @@\n+def safe_average(values: list[float]) -> float:\n+    if not values:\n+        return 0.0\n+    return sum(values) / len(values)\n",
        }],
        "added": {"core/stats.py": {1, 2, 3, 4}},
    },
    {
        "id": "MR-09-clean-java-equals",
        "title": "fix: comparacion segura de rol en servicio",
        "expect_bug": False,
        "files": {
            "src/main/java/mx/app/service/RoleCheck.java": (
                "package mx.app.service;\n"
                "public class RoleCheck {\n"
                "    public boolean isAdmin(String role) {\n"
                "        return \"ADMIN\".equals(role);\n"
                "    }\n"
                "}\n"
            ),
        },
        "changes": [{
            "new_path": "src/main/java/mx/app/service/RoleCheck.java",
            "diff": "@@ -0,0 +1,6 @@\n+package mx.app.service;\n+public class RoleCheck {\n+    public boolean isAdmin(String role) {\n+        return \"ADMIN\".equals(role);\n+    }\n+}\n",
        }],
        "added": {"src/main/java/mx/app/service/RoleCheck.java": {1, 2, 3, 4, 5, 6}},
    },
    {
        "id": "MR-10-clean-sql-migration",
        "title": "feat: tabla catalogo_sedes con UUIDv7 y auditoria",
        "expect_bug": False,
        "files": {
            "db/changelog/010_sedes.sql": (
                "CREATE TABLE IF NOT EXISTS catalogo_sedes (\n"
                "    id uuid NOT NULL DEFAULT uuidv7() PRIMARY KEY,\n"
                "    nombre varchar(120) NOT NULL,\n"
                "    activo boolean NOT NULL DEFAULT true,\n"
                "    fccreacion timestamptz NOT NULL DEFAULT now()\n"
                ");\n"
                "COMMENT ON TABLE catalogo_sedes IS 'Catálogo de sedes operativas';\n"
            ),
        },
        "changes": [{
            "new_path": "db/changelog/010_sedes.sql",
            "diff": "@@ -0,0 +1,7 @@\n+CREATE TABLE IF NOT EXISTS catalogo_sedes (\n+    id uuid NOT NULL DEFAULT uuidv7() PRIMARY KEY,\n+    nombre varchar(120) NOT NULL,\n+    activo boolean NOT NULL DEFAULT true,\n+    fccreacion timestamptz NOT NULL DEFAULT now()\n+);\n+COMMENT ON TABLE catalogo_sedes IS 'Catálogo de sedes operativas';\n",
        }],
        "added": {"db/changelog/010_sedes.sql": {1, 2, 3, 4, 5, 6, 7}},
    },
]


def _init_temp_repo(files: Dict[str, str]) -> Path:
    repo = Path(tempfile.mkdtemp(prefix="centinela-eval-mr-"))
    if org_PATH_RULES.is_file():
        (repo / ".agent").mkdir(parents=True, exist_ok=True)
        shutil.copy2(org_PATH_RULES, repo / ".agent" / "path-rules.json")
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "eval",
        "GIT_AUTHOR_EMAIL": "eval@example.com",
        "GIT_COMMITTER_NAME": "eval",
        "GIT_COMMITTER_EMAIL": "eval@example.com",
    }
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, env=env)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, env=env)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "mr-head"], check=True, env=env)
    return repo


def load_corpus(path: str) -> Dict[str, Any]:
    """Corpus externo (p. ej. de `scripts/build_mr_eval_corpus.py`, MRs reales). Solo entran los casos que una persona etiquetó
    (`expect_bug` true/false; con bug, además `expected_file` y `expected_lines`); los demás se cuentan como sin etiquetar."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    raw = data.get("cases") if isinstance(data, dict) else data
    labeled, unlabeled = [], []
    for c in raw or []:
        ok = isinstance(c.get("expect_bug"), bool) and (not c["expect_bug"] or (c.get("expected_file") and c.get("expected_lines")))
        if not ok:
            unlabeled.append(c.get("id"))
            continue
        labeled.append(dict(c, added={k: set(v) for k, v in (c.get("added") or {}).items()},
                            expected_lines=set(c.get("expected_lines") or [])))
    source = data.get("source") if isinstance(data, dict) else None
    return {"cases": labeled, "unlabeled": unlabeled, "source": source or str(path)}


def evaluate_live(corpus: List[Dict[str, Any]] = None) -> Dict[str, Any]:
    import centinela

    corpus = CORPUS if corpus is None else corpus

    tp = fp = fn = tn = 0
    total_verified_suggestions = 0
    total_relocated = 0
    total_refuted = 0
    latencies: List[float] = []
    cases_out: List[Dict[str, Any]] = []

    for case in corpus:
        repo = _init_temp_repo(case["files"])
        try:
            t0 = time.monotonic()
            res = mr_ai_review.run_ai_review(
                changes=case["changes"],
                added_by_file=case["added"],
                repo_dir=str(repo),
                deterministic=[],
                ask=lambda p: _ask_review(centinela, p),
                mr_title=case["title"],
            )
            dt = round(time.monotonic() - t0, 2)
            latencies.append(dt)
            findings = res.get("findings") or []
            total_verified_suggestions += int(res.get("verified_suggestions") or 0)
            total_relocated += int(res.get("relocated") or 0)
            total_refuted += int(res.get("refuted") or 0)

            if case["expect_bug"]:
                hit = any(
                    f["path"] == case["expected_file"]
                    and any(abs(f["line"] - ln) <= 2 for ln in case["expected_lines"])
                    for f in findings
                )
                if hit:
                    tp += 1
                    outcome = "TP"
                else:
                    fn += 1
                    outcome = "FN"
            else:
                if not findings:
                    tn += 1
                    outcome = "TN"
                else:
                    fp += 1
                    outcome = "FP"

            cases_out.append({
                "id": case["id"],
                "expect_bug": case["expect_bug"],
                "outcome": outcome,
                "status": res.get("status"),
                "latency_s": dt,
                "findings_count": len(findings),
                "verified_suggestions": res.get("verified_suggestions", 0),
                "refuted": res.get("refuted", 0),
                "relocated": res.get("relocated", 0),
                "findings": [
                    {
                        "path": f["path"],
                        "line": f["line"],
                        "severity": f["severity"],
                        "cwe": f.get("cwe"),
                        "has_verified_suggestion": bool(f.get("verified_suggestion")),
                    }
                    for f in findings
                ],
            })
        finally:
            shutil.rmtree(repo, ignore_errors=True)

    # Sin casos que lo definan, la métrica no existe: None, nunca un 100 % sin datos.
    precision = round(tp / (tp + fp), 4) if (tp + fp) else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) else None
    f1 = (round((2 * precision * recall) / (precision + recall), 4) if precision is not None and recall is not None
          and (precision + recall) else None)
    lat_sorted = sorted(latencies)
    p95 = lat_sorted[min(len(lat_sorted) - 1, int(len(lat_sorted) * 0.95))] if lat_sorted else 0.0

    return {
        "corpus_size": len(corpus),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "avg_latency_s": round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
        "p95_latency_s": p95,
        "total_verified_suggestions": total_verified_suggestions,
        "total_relocated": total_relocated,
        "total_refuted": total_refuted,
        "cases": cases_out,
    }



def _ask_review(centinela_module, prompt):
    """Cada llamada de la evaluación queda registrada como revisión de MR (costo por tarea en «Tokens IA»)."""
    from core.ai_call_context import ai_call_context
    with ai_call_context("mr_review"):
        return centinela_module.call_ai_cascade(prompt, want_json=True)

def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Live multi-MR benchmark for Centinela AI MR logic review.")
    ap.add_argument("--json", action="store_true", help="Output JSON report.")
    ap.add_argument("--corpus", default=None, help="Corpus externo etiquetado (MRs reales de scripts/build_mr_eval_corpus.py)")
    args = ap.parse_args(argv)
    if args.corpus:
        loaded = load_corpus(args.corpus)
        if not loaded["cases"]:
            print(f"Ningún caso etiquetado en {args.corpus} ({len(loaded['unlabeled'])} sin etiquetar): no hay nada que medir.")
            return 1
        report = evaluate_live(loaded["cases"])
        report.update(source=loaded["source"], unlabeled=loaded["unlabeled"])
    else:
        report = evaluate_live()
        report["source"] = "corpus sintético incluido (10 MRs escritos a mano; no mide la precisión en MRs reales)"
    pct = lambda v: "n/d" if v is None else f"{v:.2%}"  # noqa: E731
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(
            f"Centinela MR AI Review Live Benchmark ({report['corpus_size']} MRs) — "
            f"TP={report['tp']} FP={report['fp']} FN={report['fn']} TN={report['tn']} | "
            f"Precision={pct(report['precision'])} Recall={pct(report['recall'])} F1={pct(report['f1'])} | "
            f"avg={report['avg_latency_s']}s p95={report['p95_latency_s']}s | "
            f"verified_suggestions={report['total_verified_suggestions']} refuted={report['total_refuted']}"
        )
        print(f"  fuente: {report['source']}" + (f"; sin etiquetar: {len(report['unlabeled'])}" if report.get("unlabeled") else ""))
        for c in report["cases"]:
            print(
                f"  - {c['id']}: {c['outcome']} (status={c['status']}, {c['latency_s']}s, "
                f"findings={c['findings_count']}, sugg={c['verified_suggestions']}, refuted={c['refuted']})"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
