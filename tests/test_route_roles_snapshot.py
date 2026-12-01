"""Foto de qué rol exige cada ruta de la API (ADR-0026, tomada de la prueba de superficie congelada de auto-ontology).

`core.roles.required_role` es fail-closed (una escritura no listada exige Admin), así que una ruta nueva nunca queda abierta; pero queda
clasificada en silencio. Esta prueba obliga a que quien añade, quita o recalifica una ruta lo vea en el diff de `tests/golden/route_roles.json`.

Regenerar tras revisar el cambio:  python tests/test_route_roles_snapshot.py --write   (dentro de centinela-backend)
"""
import json
import sys
from pathlib import Path

GOLDEN = Path(__file__).with_name("golden") / "route_roles.json"


def current() -> dict:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import main
    from starlette.routing import Route
    from core import roles
    out = {}
    stack = list(main.app.routes)
    while stack:
        r = stack.pop()
        if type(r).__name__ == "_IncludedRouter":      # FastAPI wraps routers included with dependencies; expand them
            stack.extend(r.original_router.routes)
        elif isinstance(r, Route):
            for m in sorted(set(r.methods or []) - {"HEAD", "OPTIONS"}):
                out[f"{m} {r.path}"] = roles.required_role(m, r.path)
    return dict(sorted(out.items()))


def test_route_roles_match_the_reviewed_snapshot():
    expected = json.loads(GOLDEN.read_text())
    got = current()
    added = sorted(set(got) - set(expected))
    removed = sorted(set(expected) - set(got))
    changed = sorted(k for k in set(got) & set(expected) if got[k] != expected[k])
    assert not (added or removed or changed), (
        "La clasificación de rutas cambió. Revisa que el rol exigido sea el correcto y regenera "
        "tests/golden/route_roles.json (python tests/test_route_roles_snapshot.py --write).\n"
        f"nuevas: {added[:15]}\nretiradas: {removed[:15]}\ncon otro rol: {[(k, expected[k], got[k]) for k in changed[:15]]}")


def test_no_route_is_left_without_a_role_decision_for_writes_to_users_and_credentials():
    """Las rutas de usuarios, credenciales y activos que escriben deben exigir Admin: un cambio que las baje es un hueco."""
    got = current()
    must_admin = [k for k in got if k.split(" ", 1)[0] != "GET"
                  and any(p in k for p in ("/api/users", "/api/access-scopes", "/api/test-credentials", "vault-secret", "/api/host-containment"))
                  and "/me" not in k]
    assert must_admin, "la prueba no encontró rutas que revisar"
    assert [k for k in must_admin if got[k] != "Admin"] == []


if __name__ == "__main__":
    if "--write" in sys.argv:
        GOLDEN.write_text(json.dumps(current(), indent=1, ensure_ascii=False) + "\n")
        print(f"escrito {GOLDEN} ({len(json.loads(GOLDEN.read_text()))} rutas)")
