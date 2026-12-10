"""El framework genérico (libs/resident-agent-os) no nombra a la organización; el kit pone sus nombres con el perfil de micro-auditoría.

La lista de nombres vive aquí, del lado de la organización: resident-agent-os no guarda la lista de nadie (ROS_FORBIDDEN_NAMES)."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ROS = ROOT / "libs" / "resident-agent-os"
PROFILE = ROOT / "kit" / "add" / ".agent" / "micro-audit-profile.json"
ORG_NAMES = re.compile(r"(?i)org|grupo-b|\bc&a\b")
TEXT_SUFFIXES = {".py", ".md", ".json", ".ts", ".tsx", ".js", ".mjs", ".yml", ".yaml", ".sh", ".txt", ".sql", ".toml", ".html", ".css", ""}

pytestmark = pytest.mark.skipif(not (ROS / "scripts" / "micro_audit.py").is_file(), reason="submódulo resident-agent-os no descargado")


def _ros_files():
    out = subprocess.run(["git", "-C", str(ROS), "ls-files", "-z"], capture_output=True, text=True, check=True).stdout
    return [ROS / f for f in out.split("\0") if f]


def test_generic_framework_does_not_name_the_organization():
    hits = []
    for f in _ros_files():
        if f.suffix.lower() not in TEXT_SUFFIXES or not f.is_file():
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue   # binario
        for n, line in enumerate(text.splitlines(), 1):
            if ORG_NAMES.search(line):
                hits.append(f"{f.relative_to(ROS)}:{n}")
    assert hits == [], hits[:20]


def _audit(project: Path) -> dict:
    env = {**os.environ, "PYTHONPATH": ""}
    p = subprocess.run([sys.executable, "-B", str(ROS / "scripts" / "micro_audit.py"), "--path", str(project), "--no-tools", "--json"],
                       capture_output=True, text=True, env=env, timeout=300)
    assert p.returncode == 0, p.stderr[-2000:]
    return json.loads(p.stdout)


def _project(tmp_path: Path) -> Path:
    proj = tmp_path / "proyecto"
    (proj / "src" / "main" / "java").mkdir(parents=True)
    (proj / "src" / "main" / "java" / "OrderController.java").write_text(
        "@RestController\npublic class OrderController { public String ok() { return \"ok\"; } }\n", encoding="utf-8")
    (proj / "docs" / "specs" / "pedidos").mkdir(parents=True)
    (proj / "docs" / "specs" / "pedidos" / "spec.md").write_text("# Registro de pedido\n\nDebe ser rápido.\n", encoding="utf-8")
    (proj / "docs" / "ART-F1-03-requerimientos.md").write_text("# Requerimientos\n", encoding="utf-8")
    (proj / "AGENTS.md").write_text("# Agentes\n", encoding="utf-8")
    return proj


def test_without_the_kit_profile_the_audit_is_generic(tmp_path):
    rep = _audit(_project(tmp_path))
    assert rep["organization_profile"]["detected"] is False
    assert "ROS-MET-6CAMPOS" in {f["rule"] for f in rep["findings"]}
    assert not ORG_NAMES.search(json.dumps(rep, ensure_ascii=False))


def test_kit_profile_gives_org_names_and_policies(tmp_path):
    proj = _project(tmp_path)
    (proj / ".agent").mkdir()
    shutil.copy(PROFILE, proj / ".agent" / "micro-audit-profile.json")
    rep = _audit(proj)
    assert rep["organization_profile"]["detected"] is True
    assert rep["organization_profile"]["framework"] == "Metodología y Estándares org"
    rules = {f["rule"]: f for f in rep["findings"]}
    assert {"org-MET-6CAMPOS", "org-MET-CRITERIO-SUBJETIVO", "org-SPRING-PREAUTHORIZE"} <= set(rules)
    assert rules["org-MET-6CAMPOS"]["standard"].startswith("Metodología the organization (Manual v3.7) — Etapa 1")
    controls = {c["control_id"]: c for c in rep["standards_matrix"]}
    assert controls["org-MET-WCAG"]["name"].endswith("(obligatoria en proyectos org)")
    assert "docs/ART-F1-03-requerimientos.md" in controls["org-MET-CIERRE"]["evidence"]
    assert not any(k.startswith("ROS-") for k in controls)
