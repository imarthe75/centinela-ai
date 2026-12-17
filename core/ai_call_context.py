"""Para qué es una llamada a la cascada de IA y a qué hallazgo pertenece.

`centinela._record_ai_usage()` guarda ambos datos en `ai_provider_usage` (migración 0011). Viajan en un contexto, no como parámetros de
`call_ai_cascade()`, para no cambiar su firma (pruebas y verificadores la sustituyen por funciones propias).

    with ai_call_context("correlation", vuln["id"]):
        content = call_ai_cascade(prompt)
"""
import contextlib
import contextvars
from typing import Iterator, Optional, Tuple

PURPOSES = ("correlation", "verification", "mr_review", "incident_summary", "remediation_report", "agent_review", "investigation",
            "evaluation")
_CTX: contextvars.ContextVar = contextvars.ContextVar("ai_call_context", default=(None, None))
_META_CTX: contextvars.ContextVar = contextvars.ContextVar(
    "ai_call_context_meta",
    default={"purpose": None, "vuln_id": None, "prompt_version": None, "prompt_hash": None},
)


@contextlib.contextmanager
def ai_call_context(
    purpose: str,
    vuln_id=None,
    *,
    prompt_version: Optional[str] = None,
    prompt_hash: Optional[str] = None,
) -> Iterator[None]:
    """Marca las llamadas hechas dentro del bloque. `purpose` debe ser uno de PURPOSES (un error de escritura no se guarda en silencio)."""
    if purpose not in PURPOSES:
        raise ValueError(f"propósito de llamada a IA desconocido: {purpose!r} (válidos: {', '.join(PURPOSES)})")
    vid = str(vuln_id) if vuln_id else None
    token = _CTX.set((purpose, vid))
    meta_token = _META_CTX.set(
        {
            "purpose": purpose,
            "vuln_id": vid,
            "prompt_version": prompt_version,
            "prompt_hash": prompt_hash,
        }
    )
    try:
        yield
    finally:
        _META_CTX.reset(meta_token)
        _CTX.reset(token)


def current() -> Tuple[Optional[str], Optional[str]]:
    """(propósito, id del hallazgo) del bloque actual, o (None, None)."""
    return _CTX.get()


def current_meta() -> dict:
    """Metadatos completos de la llamada IA actual (purpose, vuln_id, prompt_version, prompt_hash)."""
    return dict(_META_CTX.get())
