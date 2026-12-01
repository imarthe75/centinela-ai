"""Tokens de API por persona (ADR-0026).

Un token permite a un script o a un agente llamar a la API sin la sesión del navegador. Actúa con el rol (nunca mayor que el de quien
lo crea) y el alcance de datos de su dueño, caduca y se revoca al instante. Solo una sesión de Authentik puede crear o revocar tokens:
un token (ni el token de servicio) no puede crear sucesores.
"""
import logging
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from core import agent_ledger, api_tokens, auth, roles

logger = logging.getLogger(__name__)
router = APIRouter()


class ApiTokenIn(BaseModel):
    """Datos del token: nombre para reconocerlo, rol (por omisión el del dueño) y vigencia en días."""
    name: str = Field(..., min_length=1, max_length=100)
    role: Optional[str] = Field(None, pattern="^(Viewer|Auditor|Analyst|Admin)$")
    expires_in_days: int = Field(api_tokens.DEFAULT_DAYS, ge=1, le=api_tokens.MAX_DAYS)


def _session_caller(request: Request):
    """(claims, owner name, role) of a signed-in session; 403 for a token caller. With API auth off there is no caller to check."""
    if auth.mode() == "off":
        return None, "auth-off", "Admin"
    claims = getattr(request.state, "user", None)
    if not claims or api_tokens.is_token_caller(claims):
        raise HTTPException(status_code=403, detail="Los tokens solo se gestionan con una sesión iniciada, no con otro token.")
    role = roles.role_of(claims)
    if role is None:
        raise HTTPException(status_code=403, detail="Tu usuario no tiene un rol de Centinela.")
    return claims, str(claims.get("preferred_username") or claims.get("email") or claims.get("sub")), role


@router.post("/api/api-tokens", summary="Crear un token de API")
def create_api_token(body: ApiTokenIn, request: Request):
    """Crea un token y lo devuelve **una sola vez** en `token`. El rol pedido no puede superar el tuyo (403)."""
    _, owner, my_role = _session_caller(request)
    role = body.role or my_role
    if roles.LEVEL[role] > roles.LEVEL[my_role]:
        raise HTTPException(status_code=403, detail=f"No puedes crear un token con rol {role}: tu rol es {my_role}.")
    try:
        out = api_tokens.create(name=body.name, owner=owner, role=role, created_by=owner, days=body.expires_in_days)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    agent_ledger.record_action("api_token_created", f"Token '{out['name']}' ({role}) para {owner}, vence {out['expires_at'][:10]}",
                               entity_type="api_token", entity_id=out["id"], actor=owner)
    return out


@router.get("/api/api-tokens", summary="Listar tokens de API")
def list_api_tokens(request: Request, all: bool = False):
    """Tus tokens (sin el secreto). Un administrador puede pedir `all=true` para ver los de todos."""
    _, owner, my_role = _session_caller(request)
    if all and my_role != "Admin":
        raise HTTPException(status_code=403, detail="Solo un administrador ve los tokens de otras personas.")
    return {"tokens": api_tokens.list_tokens(None if all else owner)}


@router.delete("/api/api-tokens/{token_id}", summary="Revocar un token de API")
def revoke_api_token(token_id: str, request: Request):
    """Revoca un token propio de inmediato. Un administrador puede revocar el de cualquiera."""
    _, who, my_role = _session_caller(request)
    row = api_tokens.revoke(token_id, by=who, owner=None if my_role == "Admin" else who)
    if not row:
        raise HTTPException(status_code=404, detail="Token no encontrado, ya revocado o no es tuyo.")
    agent_ledger.record_action("api_token_revoked", f"Token '{row['name']}' de {row['owner']} revocado por {who}",
                               entity_type="api_token", entity_id=token_id, actor=who)
    return {"revoked": token_id}
