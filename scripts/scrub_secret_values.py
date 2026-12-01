#!/usr/bin/env python3
"""Barrido retroactivo: quita de lo ya guardado los VALORES de secretos que los motores escribieron antes de enmascararlos (ADR-0026).

Idea tomada de `withhold_pii_column_values` de auto-ontology: cuando una protección llega después de los datos, se aplica también a lo
que ya está guardado. Usa la misma función que protege los prompts (`core.prompt_redaction.redact_secrets`): la CLAVE se conserva, el
VALOR pasa a `<REDACTED>`.

  vulnerability_log.description    se redacta en sitio
  vulnerability_log.fix_patch      un diff con el secreto ya no aplica si se redacta: se deja NULL (remediación manual) y su
                                   remediation_history.can_automate pasa a 'false'
  remediation_history.action_taken/output/log_output   se redactan en sitio
  vulnerability_log.url_path       NO se toca: forma parte del fingerprint (se informa cuántas filas lo traen)

Por omisión solo SIMULA y cuenta. Con --apply escribe, por lotes y cada lote en su transacción, y deja un registro en agent_actions.
No guarda copia de los valores originales: guardarlos anularía el propósito.
  docker exec -i centinela-backend python3 scripts/scrub_secret_values.py [--apply]
"""
import argparse
import logging
import sys

sys.path.insert(0, "/app")
from core import agent_ledger, db_manager                       # noqa: E402
from core.prompt_redaction import redact_secrets                 # noqa: E402

logger = logging.getLogger("scrub_secret_values")
BATCH = 500
MAX_CHARS = 300_000     # a text this long is not a finding: report it instead of running a regex over it
PREFILTER = (r"(password|passwd|pwd|secret|api[_-]?key|credential|token|private[_-]?key|bearer|salt)[a-z_.-]*[\"']?[[:space:]]*[:=]"
             r"|://[^/[:space:]:@]+:[^/[:space:]@]+@|BEGIN [A-Z ]*PRIVATE KEY|AKIA[0-9A-Z]{16}|glpat-|gh[pousr]_|xox[abprs]-|AIza|eyJ[A-Za-z0-9_-]{8,}\.")

TARGETS = [("public.vulnerability_log", "description"), ("public.remediation_history", "action_taken"),
           ("public.remediation_history", "output"), ("public.remediation_history", "log_output")]


def scrub_column(cur, table: str, col: str, apply: bool) -> dict:
    stats = {"rows": 0, "redacted": 0, "values": 0, "skipped_too_long": 0}
    last = "00000000-0000-0000-0000-000000000000"
    while True:
        cur.execute(f"SELECT id::text, {col} FROM {table} WHERE id::text > %s AND {col} ~* %s ORDER BY id::text LIMIT %s", (last, PREFILTER, BATCH))
        rows = cur.fetchall()
        if not rows:
            return stats
        for rid, text in rows:
            last = rid
            stats["rows"] += 1
            if len(text) > MAX_CHARS:
                stats["skipped_too_long"] += 1
                continue
            new, n = redact_secrets(text)
            if n:
                stats["redacted"] += 1
                stats["values"] += n
                if apply:
                    cur.execute(f"UPDATE {table} SET {col} = %s WHERE id::text = %s", (new, rid))


def scrub_patches(cur, apply: bool) -> dict:
    stats = {"rows": 0, "nulled": 0}
    cur.execute("SELECT id::text, fix_patch FROM public.vulnerability_log WHERE fix_patch IS NOT NULL")
    for vid, patch in cur.fetchall():
        stats["rows"] += 1
        if len(patch) <= MAX_CHARS and redact_secrets(patch)[1]:
            stats["nulled"] += 1
            if apply:
                cur.execute("UPDATE public.vulnerability_log SET fix_patch = NULL WHERE id::text = %s", (vid,))
                cur.execute("UPDATE public.remediation_history SET can_automate = 'false' WHERE vuln_id::text = %s", (vid,))
    return stats


def url_path_exposure(cur) -> int:
    cur.execute("SELECT id::text, url_path FROM public.vulnerability_log WHERE url_path ~* %s", (PREFILTER,))
    return sum(1 for _, p in cur.fetchall() if redact_secrets(p)[1])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--apply", action="store_true", help="escribe los cambios (por omisión solo cuenta)")
    args = ap.parse_args()
    report = {}
    for table, col in TARGETS:
        with db_manager.get_db_cursor() as cur:
            report[f"{table}.{col}"] = scrub_column(cur, table, col, args.apply)
    with db_manager.get_db_cursor() as cur:
        report["vulnerability_log.fix_patch"] = scrub_patches(cur, args.apply)
        report["vulnerability_log.url_path (no se modifica)"] = {"con_valor": url_path_exposure(cur)}
    mode = "APLICADO" if args.apply else "SIMULACIÓN"
    print(f"== {mode} ==")
    for k, v in report.items():
        print(f"{k}: {v}")
    if args.apply:
        agent_ledger.record_action("secret_values_scrubbed", "Barrido retroactivo de valores de secretos en lo almacenado",
                                   actor="scripts/scrub_secret_values.py", detail=report)
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    sys.exit(main())
