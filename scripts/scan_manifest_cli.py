#!/usr/bin/env python3
"""CLI para inspeccionar, comparar y reanudar manifiestos de barrido de flota GitLab (`core/scan_manifest.py`).

Uso:
  python3 scripts/scan_manifest_cli.py status  <ruta_manifiesto.json>
  python3 scripts/scan_manifest_cli.py pending <ruta_manifiesto.json> [--no-failed] [--no-interrupted]
  python3 scripts/scan_manifest_cli.py compare <anterior.json> <nuevo.json>
  python3 scripts/scan_manifest_cli.py resume  <ruta_manifiesto.json> [--instance primary]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.scan_manifest import ScanManifest, compare_manifests


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Gestionar manifiestos reanudables de barridos GitLab.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Mostrar resumen JSON de un manifiesto.")
    p_status.add_argument("manifest", help="Ruta al archivo JSON del manifiesto.")

    p_pending = sub.add_parser("pending", help="Listar objetivos pendientes/fallidos/interrumpidos.")
    p_pending.add_argument("manifest", help="Ruta al archivo JSON del manifiesto.")
    p_pending.add_argument("--no-failed", action="store_true", help="Excluir objetivos con estado failed.")
    p_pending.add_argument("--no-interrupted", action="store_true", help="Excluir objetivos interrumpidos (running).")

    p_compare = sub.add_parser("compare", help="Comparar dos corridas de barrido.")
    p_compare.add_argument("older", help="Manifiesto de la corrida anterior.")
    p_compare.add_argument("newer", help="Manifiesto de la corrida más reciente.")

    p_resume = sub.add_parser("resume", help="Reanudar un barrido GitLab desde el manifiesto indicado.")
    p_resume.add_argument("manifest", help="Ruta al archivo JSON del manifiesto.")
    p_resume.add_argument("--instance", default=None, help="Clave de instancia GitLab (por omisión la del manifiesto).")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "status":
        m = ScanManifest.load(args.manifest)
        print(json.dumps({"summary": m.summary(), "pending_count": len(m.pending_targets())}, indent=2, ensure_ascii=False))
        return 0
    if args.command == "pending":
        m = ScanManifest.load(args.manifest)
        targets = m.pending_targets(
            include_failed=not args.no_failed,
            include_interrupted=not args.no_interrupted,
        )
        print(json.dumps({"run_id": m.data.get("run_id"), "pending": targets}, indent=2, ensure_ascii=False))
        return 0
    if args.command == "compare":
        diff = compare_manifests(ScanManifest.load(args.older), ScanManifest.load(args.newer))
        print(json.dumps(diff, indent=2, ensure_ascii=False))
        return 0
    if args.command == "resume":
        from auditors.gitlab_integration import GitLabIntegrator
        m = ScanManifest.load(args.manifest)
        instance = args.instance or m.data.get("instance") or None
        res = GitLabIntegrator(instance=instance).scan_all_projects(resume_manifest=args.manifest)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
