"""Guardia contra marcadores de redaccion ('***REMOVED-SECRET***') en codigo vivo y configuracion (Ola 1).

Evita la regresion documentada en centinela-developer-standards §7.10, donde un marcador literal
de redaccion escrito como valor por defecto rompio llamadas a proveedores y conexiones en silencio.
"""
import ast
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]
MARKER = "***REMOVED-" + "SECRET***"

PROD_DIRS = ("api", "auditors", "core", "discovery", "remediation", "workers")
PROD_FILES = ("centinela.py", "main.py", "sentinel.py")


def _iter_prod_py():
    for fname in PROD_FILES:
        p = ROOT / fname
        if p.exists():
            yield p
    for d in PROD_DIRS:
        base = ROOT / d
        if not base.exists():
            continue
        for p in sorted(base.rglob("*.py")):
            if "__pycache__" not in p.parts:
                yield p


def _docstring_nodes(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
                if isinstance(node.body[0].value.value, str):
                    ids.add(id(node.body[0].value))
    return ids


def test_no_redaction_marker_literals_in_production_python():
    offenders = []
    for path in _iter_prod_py():
        source = path.read_text(encoding="utf-8", errors="replace")
        if MARKER not in source:
            continue
        tree = ast.parse(source, filename=str(path))
        doc_ids = _docstring_nodes(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in doc_ids:
                if MARKER in node.value:
                    offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    assert not offenders, f"Marcador de redaccion encontrado en codigo ejecutable: {offenders}"


def test_no_redaction_marker_in_compose_or_requirements():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    bad_lines = [
        idx for idx, line in enumerate(compose.splitlines(), 1)
        if not line.lstrip().startswith("#") and MARKER in line
    ]
    assert not bad_lines, f"Marcador de redaccion en docker-compose.yml lineas: {bad_lines}"

    reqs = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert "flask-cors" not in reqs.lower(), "Dependencia sin uso flask-cors no debe estar en requirements.txt"
