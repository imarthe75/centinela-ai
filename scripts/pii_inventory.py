#!/usr/bin/env python3
"""Inventario de columnas con datos personales de la base de Centinela (o de otra: DB_HOST/DB_NAME/DB_USER/DB_PASSWORD).

Lee solo `information_schema` y los comentarios (core.personal_data.inventory_from_catalog): nunca valores. Sirve de evidencia para
ISO 27001 5.9/5.12/5.34 y para ver qué columnas aún no declaran su clasificación.
  docker exec -i centinela-backend python3 scripts/pii_inventory.py [--json]
"""
import json
import sys
from collections import Counter

sys.path.insert(0, "/app")
from core import db_manager                          # noqa: E402
from core.personal_data import inventory_from_catalog   # noqa: E402


def main() -> int:
    with db_manager.get_db_cursor() as cur:
        inv = inventory_from_catalog(cur)
    if "--json" in sys.argv:
        print(json.dumps(inv, ensure_ascii=False, indent=1))
        return 0
    print(f"{len(inv)} columna(s) con datos personales; {sum(1 for r in inv if r['declared'])} con clasificación declarada; "
          f"{sum(1 for r in inv if r['sensitive'])} sensibles.")
    print("por categoría:", dict(Counter(r["category"] for r in inv)))
    for r in inv:
        flag = ("clasificada" if r["declared"] else "SIN CLASIFICAR") + (", sensible" if r["sensitive"] else "") + (", protegida" if r["protected"] else "")
        print(f"  {r['schema']}.{r['table']}.{r['column']} ({r['type']}) {r['category']} — {flag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
