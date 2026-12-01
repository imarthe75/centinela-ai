"""Tokens de API por persona (ADR-0026).

Formato `cnt_<43 caracteres urlsafe>` (256 bits). Solo se guarda su SHA-256; la comparación es por búsqueda del hash, que no filtra
el token por tiempo de respuesta porque el token tiene entropía completa. Un token actúa con las `claims` sintéticas que construye
`claims_for`: mismo rol (grupo de Authentik equivalente) y mismo dueño (para el alcance de datos), nunca más.
"""
import hashlib
import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from core import db_manager
from core.roles import LEVEL

logger = logging.getLogger("centinela.api_tokens")

PREFIX = "cnt_"
SUBJECT_PREFIX = "api-token:"
DEFAULT_DAYS = 90
MAX_DAYS = 365
MAX_ACTIVE_PER_OWNER = 20
ROLE_GROUP = {"Admin": "Centinela Admin", "Analyst": "Centinela Analyst", "Auditor": "Centinela Auditor", "Viewer": "Centinela Viewer"}


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def is_api_token(value: str) -> bool:
    return value.startswith(PREFIX)


def is_token_caller(claims: Optional[Dict[str, Any]]) -> bool:
    """True when the caller authenticated with an API token (or the service token): neither may manage tokens."""
    sub = str((claims or {}).get("sub") or "")
    return sub == "service-token" or sub.startswith(SUBJECT_PREFIX)


def claims_for(row: Dict[str, Any]) -> Dict[str, Any]:
    return {"sub": SUBJECT_PREFIX + row["id"], "preferred_username": row["owner"], "groups": [ROLE_GROUP[row["role"]]],
            "api_token_name": row["name"]}


def create(*, name: str, owner: str, role: str, created_by: str, days: int = DEFAULT_DAYS) -> Dict[str, Any]:
    """Creates a token and returns its metadata plus the clear token (the only time it is available)."""
    if role not in LEVEL:
        raise ValueError(f"rol desconocido: {role}")
    if not 1 <= days <= MAX_DAYS:
        raise ValueError(f"la vigencia debe estar entre 1 y {MAX_DAYS} días")
    token = PREFIX + secrets.token_urlsafe(32)
    expires = datetime.now(timezone.utc) + timedelta(days=days)
    with db_manager.get_db_cursor() as cur:
        cur.execute("""SELECT count(*) FROM public.api_tokens WHERE lower(owner) = lower(%s) AND revoked_at IS NULL AND expires_at > now()""", (owner,))
        if cur.fetchone()[0] >= MAX_ACTIVE_PER_OWNER:
            raise ValueError(f"ya tienes {MAX_ACTIVE_PER_OWNER} tokens vigentes: revoca alguno antes de crear otro")
        cur.execute("""INSERT INTO public.api_tokens (name, token_hash, token_prefix, owner, role, created_by, expires_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id::text, created_at""",
                    (name.strip(), hash_token(token), token[:8], owner, role, created_by, expires))
        tid, created = cur.fetchone()
    return {"id": tid, "name": name.strip(), "token": token, "token_prefix": token[:8], "owner": owner, "role": role,
            "created_at": created.isoformat(), "expires_at": expires.isoformat()}


def authenticate(token: str) -> Optional[Dict[str, Any]]:
    """Claims for a valid, unexpired, unrevoked token; None otherwise. Refreshes last_used_at at most once a minute."""
    if not is_api_token(token):
        return None
    with db_manager.get_db_cursor() as cur:
        cur.execute("""SELECT id::text, name, owner, role FROM public.api_tokens
                        WHERE token_hash = %s AND revoked_at IS NULL AND expires_at > now()""", (hash_token(token),))
        row = cur.fetchone()
        if not row:
            return None
        cur.execute("""UPDATE public.api_tokens SET last_used_at = now()
                        WHERE id::text = %s AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')""", (row[0],))
    return claims_for({"id": row[0], "name": row[1], "owner": row[2], "role": row[3]})


def list_tokens(owner: Optional[str]) -> List[Dict[str, Any]]:
    """Tokens of `owner`, or every token when owner is None (administrators). Never returns the hash."""
    sql = """SELECT id::text, name, token_prefix, owner, role, created_by, created_at, expires_at, last_used_at, revoked_at,
                    (revoked_at IS NULL AND expires_at > now()) AS active
               FROM public.api_tokens"""
    params: tuple = ()
    if owner is not None:
        sql += " WHERE lower(owner) = lower(%s)"
        params = (owner,)
    sql += " ORDER BY created_at DESC"
    with db_manager.get_db_cursor() as cur:
        cur.execute(sql, params)
        cols = [d[0] for d in cur.description]
        rows = [dict(zip(cols, r)) for r in cur.fetchall()]
    for r in rows:
        for k in ("created_at", "expires_at", "last_used_at", "revoked_at"):
            r[k] = r[k].isoformat() if r.get(k) else None
    return rows


def revoke(token_id: str, *, by: str, owner: Optional[str]) -> Optional[Dict[str, Any]]:
    """Revokes a token; `owner` restricts to that owner's tokens (None = any, for administrators). None when it does not exist."""
    sql = """UPDATE public.api_tokens SET revoked_at = now(), revoked_by = %s
              WHERE id::text = %s AND revoked_at IS NULL"""
    params: list = [by, token_id]
    if owner is not None:
        sql += " AND lower(owner) = lower(%s)"
        params.append(owner)
    sql += " RETURNING name, owner"
    with db_manager.get_db_cursor() as cur:
        cur.execute(sql, params)
        row = cur.fetchone()
    return {"name": row[0], "owner": row[1]} if row else None
