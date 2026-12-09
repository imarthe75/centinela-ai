"""Respuesta 500 uniforme para la API: traza completa en el log y un mensaje sin detalles internos para el cliente.

`raise HTTPException(500, detail=str(e))` tenía dos problemas: el error no quedaba en el log con su traza (regla 6 de AGENTS.md) y el
texto de la excepción (consultas SQL, rutas, nombres de host) llegaba al navegador (CWE-209). `internal_error()` registra la excepción
con `exc_info` y devuelve un `HTTPException` 500 cuyo detalle solo lleva un número de referencia para buscarla en el log.
"""
import inspect
import logging
import uuid

from fastapi import HTTPException

logger = logging.getLogger("centinela.api")


def internal_error(exc: BaseException, where: str = "") -> HTTPException:
    """Registra `exc` con su traza y devuelve el HTTPException 500 que debe lanzarse (`raise internal_error(e)`).

    `where` identifica la operación en el log; si se omite, se usa el nombre de la función que llama.
    """
    if not where:
        frame = inspect.currentframe()
        caller = frame.f_back if frame is not None else None
        where = caller.f_code.co_name if caller is not None else "api"
    ref = uuid.uuid4().hex[:12]
    logger.error("[%s] error interno ref=%s: %s", where, ref, exc, exc_info=exc)
    return HTTPException(status_code=500, detail=f"Error interno del servidor (referencia {ref}). El detalle quedó en el log del backend.")
