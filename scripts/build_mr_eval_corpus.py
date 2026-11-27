#!/usr/bin/env python3
"""Arma un corpus de MRs REALES para medir la revisión de lógica con IA (`auditors/mr_ai_review.py`) con verdad anotada por una persona.

Solo lee GitLab (cambios del MR y el contenido de cada archivo cambiado en el commit del MR); no comenta ni cambia nada. Escribe un JSON
con los casos SIN etiquetar: una persona llena, por MR, `expect_bug` (true/false), `expected_file`, `expected_lines` y `labeled_by`.
`scripts/eval_mr_ai_review.py --corpus <archivo>` solo evalúa los casos etiquetados y reporta cuántos quedaron sin etiquetar.

El archivo contiene código del cliente: se escribe en `data/mr_eval_corpus/` (carpeta interna, fuera de git y de cualquier ruta servida),
nunca en el repositorio.

Uso:
  python3 scripts/build_mr_eval_corpus.py --project grupo/proyecto --mr 57 --mr 61 [--instance gitlab2] [--out data/mr_eval_corpus/x.json]
  python3 scripts/build_mr_eval_corpus.py --project grupo/proyecto --merged 20       # los últimos 20 MRs fusionados
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditors.mr_review import MRReviewer, parse_added_lines  # noqa: E402

logger = logging.getLogger("build_mr_eval_corpus")
OUT_DIR = ROOT / "data" / "mr_eval_corpus"
MAX_FILE_BYTES = 256 * 1024
LABEL_FIELDS = {"expect_bug": None, "expected_file": None, "expected_lines": [], "labeled_by": None, "label_note": None}


def build_case(rv: MRReviewer, project: str, iid: int) -> Optional[Dict[str, Any]]:
    """Un caso a partir de un MR real: diffs, líneas agregadas y archivos completos en el commit del MR."""
    mr = rv.get_mr(project, iid)
    changes = rv.get_mr_changes(project, iid).get("changes") or []
    head = (mr.get("diff_refs") or {}).get("head_sha") or mr.get("sha")
    files: Dict[str, str] = {}
    added: Dict[str, List[int]] = {}
    kept_changes = []
    for ch in changes:
        path = ch.get("new_path")
        if not path or ch.get("deleted_file") or not ch.get("diff"):
            continue
        r = rv._api("GET", f"/projects/{quote(project, safe='')}/repository/files/{quote(path, safe='')}/raw", params={"ref": head})
        if r.status_code != 200 or len(r.content) > MAX_FILE_BYTES or b"\0" in r.content[:8192]:
            logger.info("%s!%s: %s omitido (estado %s, %d bytes o binario)", project, iid, path, r.status_code, len(r.content))
            continue
        files[path] = r.content.decode("utf-8", errors="replace")
        added[path] = sorted(parse_added_lines(ch["diff"]))
        kept_changes.append({"new_path": path, "diff": ch["diff"]})
    if not files:
        return None
    return {"id": f"{project}!{iid}", "title": mr.get("title") or "", "web_url": mr.get("web_url"), "head_sha": head,
            "files": files, "changes": kept_changes, "added": added, **LABEL_FIELDS}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--project", required=True, help="ruta del proyecto en GitLab (grupo/proyecto)")
    ap.add_argument("--instance", default=None, help="instancia de GitLab (primary, gitlab2...)")
    ap.add_argument("--mr", type=int, action="append", default=[], help="iid del MR (repetible)")
    ap.add_argument("--merged", type=int, default=0, help="tomar los últimos N MRs fusionados")
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    rv = MRReviewer(instance=a.instance)
    iids = list(a.mr)
    if a.merged:
        r = rv._api("GET", f"/projects/{quote(a.project, safe='')}/merge_requests",
                    params={"state": "merged", "order_by": "updated_at", "per_page": min(a.merged, 100)})
        r.raise_for_status()
        iids += [m["iid"] for m in r.json()]
    if not iids:
        ap.error("indica --mr o --merged")
    cases = [c for c in (build_case(rv, a.project, iid) for iid in dict.fromkeys(iids)) if c]
    out = Path(a.out) if a.out else OUT_DIR / f"{a.project.replace('/', '__')}_{date.today().isoformat()}.json"
    if ROOT in out.resolve().parents and OUT_DIR.resolve() not in out.resolve().parents:
        ap.error(f"el corpus lleva código del cliente: guárdalo dentro de {OUT_DIR.relative_to(ROOT)}/")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"source": f"{a.project} ({a.instance or 'primary'})", "built_at": date.today().isoformat(),
                               "labeling": "llenar expect_bug, expected_file, expected_lines y labeled_by en cada caso",
                               "cases": cases}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{len(cases)} casos sin etiquetar en {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
