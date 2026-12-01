"""Golden de detectores (ADR-0026, de `test_golden` y `dal_surface` de auto-ontology).

Las pruebas por regla comprueban cada detector en aislamiento; esta fotografía comprueba que, sobre un mismo corpus con fallos sembrados,
el CONJUNTO de lo que Centinela reporta no cambia sin que alguien lo vea (una regla que deja de disparar, una que dispara de más, otra
severidad). Es la red contra regresiones entre reglas, como el recorte de ast-grep o el cambio de fingerprint.

Alcance honesto: la foto congela el comportamiento ACTUAL; no afirma que cada resultado sea correcto. Lo sembrado que DEBE detectarse está
en PLANTED (recall), y los archivos limpios deben dar cero (falsos positivos).

Regenerar tras revisar el cambio:  python tests/test_detector_golden.py --write   (dentro de centinela-backend)
"""
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "tests" / "fixtures" / "detector_corpus"
GOLDEN = Path(__file__).with_name("golden") / "detector_findings.json"

PLANTED = {
    "UserController.java": {"CORS-WILDCARD-ORIGIN", "HARDCODED-SECRET", "BLOCKING-THREAD-SLEEP", "REQUESTBODY-WITHOUT-VALID"},
    "Tramite.java": {"JPA-ENTITY-MISSING-VERSION"},
    "app.component.html": {"WCAG-1.1.1-IMG-MISSING-ALT", "WCAG-1.3.1-FORM-CONTROL-NO-LABEL"},
    "V1__init.sql": {"SQL-TABLE-WITHOUT-PRIMARY-KEY", "SQL-FLOAT-FOR-MONEY", "PII-CARD-NUMBER-PLAINTEXT", "PII-COLUMN-UNCLASSIFIED"},
    "application.properties": {"CONFIG-SECRET-LITERAL", "CONFIG-JWT-SECRET-LITERAL", "SPRING-JPA-DDL-AUTO-SCHEMA-CHANGE"},
    "handler.py": {"CODE-INJECTION-EVAL", "CMD-INJECTION-OS-SYSTEM", "CMD-INJECTION-SHELL-TRUE", "SQL-INJECTION-FSTRING"},
}
CLEAN = ["Clean.java"]


def current() -> dict:
    sys.path.insert(0, str(ROOT))
    from auditors import (auditor_accessibility_wcag as wcag, auditor_arch_rules as arch, auditor_business_rules as biz,
                          auditor_master_vulnerabilities as sast, auditor_standards_rules as std)
    scanners = (sast.scan_sast_code, std.scan_standards_rules, arch.scan_arch_rules, wcag.audit_wcag_accessibility, biz.scan_business_rules)
    out = {}
    for f in sorted(os.listdir(CORPUS)):
        text = (CORPUS / f).read_text()
        rows = set()
        for fn in scanners:
            for x in fn("corpus/" + f, text):
                rows.add(f"{x['cve_id']}|{x['severity']}")
        out[f] = sorted(rows)
    return out


def test_every_planted_flaw_is_still_detected():
    got = current()
    for f, rules in PLANTED.items():
        missing = rules - {r.split("|")[0] for r in got[f]}
        assert not missing, f"{f}: dejó de detectarse {sorted(missing)}"


def test_clean_files_produce_no_findings():
    got = current()
    for f in CLEAN:
        assert got[f] == [], f"{f}: falso positivo {got[f]}"


def test_the_set_of_findings_matches_the_reviewed_snapshot():
    expected = json.loads(GOLDEN.read_text())
    got = current()
    diff = {f: {"nuevas": sorted(set(got.get(f, [])) - set(expected.get(f, []))), "perdidas": sorted(set(expected.get(f, [])) - set(got.get(f, [])))}
            for f in sorted(set(got) | set(expected)) if got.get(f) != expected.get(f)}
    assert not diff, ("Lo que se detecta sobre el corpus cambió. Revisa si es intencional y regenera tests/golden/detector_findings.json "
                      f"(python tests/test_detector_golden.py --write):\n{json.dumps(diff, indent=1, ensure_ascii=False)}")


if __name__ == "__main__":
    if "--write" in sys.argv:
        GOLDEN.write_text(json.dumps(current(), indent=1, ensure_ascii=False) + "\n")
        print(f"escrito {GOLDEN}")
