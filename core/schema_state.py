"""Revisión de esquema aplicada frente a la que el código espera (head de Alembic).

Un servicio que arranca con el código nuevo sobre una base sin migrar falla en silencio en las consultas que usan lo nuevo. La
preparación (`/api/health/ready`) compara la revisión de la base con el head de `database/migrations` y responde "no lista" mientras
difieran.
"""
import logging
import os
from typing import List, Optional

logger = logging.getLogger(__name__)

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MIGRATIONS_DIR = os.path.join(_ROOT, "database", "migrations")


def code_heads() -> List[str]:
    """Revisiones head del código (una sola cuando la historia es lineal; más de una = migraciones sin fusionar)."""
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    cfg = Config(os.path.join(_ROOT, "alembic.ini"))
    cfg.set_main_option("script_location", MIGRATIONS_DIR)
    return sorted(ScriptDirectory.from_config(cfg).get_heads())


def database_revision(cur) -> Optional[str]:
    """Revisión que la base declara en `alembic_version`; None si la tabla no existe o está vacía."""
    cur.execute("SELECT to_regclass('public.alembic_version') IS NOT NULL")
    if not cur.fetchone()[0]:
        return None
    cur.execute("SELECT version_num FROM public.alembic_version")
    rows = cur.fetchall()
    return rows[0][0] if len(rows) == 1 else None


def schema_status(cur) -> dict:
    """{'ok': bool, 'database': rev|None, 'code': [heads]}. ok solo si hay un único head y la base está exactamente en él."""
    heads = code_heads()
    rev = database_revision(cur)
    return {"ok": len(heads) == 1 and rev == heads[0], "database": rev, "code": heads}
