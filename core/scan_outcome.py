"""Resultado honesto de un motor de escaneo: qué sondeos terminaron y cuáles no (ADR-0026).

Un motor que cierra (RESOLVED) lo que "ya no reproduce" solo puede hacerlo si miró de verdad. Si un sondeo falló (el sitio no respondió,
una herramienta agotó su tiempo), la ausencia de un hallazgo no significa corrección: es un hueco en lo observado. El patrón viene del
contrato de conectores de auto-ontology (un error tipado por lo que el llamador puede hacer) y de su regla de no dar por vacío un
resultado sin verificarlo; aquí el motor registra sus fallos y `may_reconcile()` decide si es seguro cerrar hallazgos.

Tipos de fallo (lo que se puede hacer al respecto):
  unreachable  el destino no respondió: reintentar cuando vuelva
  timeout      se agotó el tiempo: reintentar o subir el límite
  tool_error   falló la herramienta o el código del motor: corregir el motor
"""
import logging
import subprocess
from typing import Any, Dict, List, Optional

logger = logging.getLogger("centinela.scan_outcome")

UNREACHABLE = "unreachable"
TIMEOUT = "timeout"
TOOL_ERROR = "tool_error"


def classify_error(exc: BaseException) -> str:
    """Tipo de fallo de una excepción (sin depender de que `requests` esté instalado)."""
    try:
        import requests
        if isinstance(exc, requests.exceptions.Timeout):
            return TIMEOUT
        if isinstance(exc, requests.exceptions.ConnectionError):
            return UNREACHABLE
    except ImportError:      # pragma: no cover
        pass
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return TIMEOUT
    if isinstance(exc, (ConnectionError, OSError)) and not isinstance(exc, (FileNotFoundError, PermissionError)):
        return UNREACHABLE
    return TOOL_ERROR


class ScanOutcome:
    """Acumula los sondeos que fallaron en una corrida de un motor sobre un destino."""

    def __init__(self, engine: str, target: str = "") -> None:
        self.engine = engine
        self.target = target
        self.failures: List[Dict[str, str]] = []

    def failed(self, probe: str, error: Any) -> None:
        kind = classify_error(error) if isinstance(error, BaseException) else TOOL_ERROR
        self.failures.append({"probe": probe, "kind": kind, "detail": str(error)[:200]})

    @property
    def complete(self) -> bool:
        return not self.failures

    def may_reconcile(self) -> bool:
        """True solo si todos los sondeos terminaron; con un hueco, lo que no se vio no puede darse por corregido."""
        if self.failures:
            logger.warning("[%s] %s: %d sondeo(s) no terminaron (%s): no se cierran hallazgos por ausencia en esta corrida.",
                           self.engine, self.target, len(self.failures), ", ".join(f"{f['probe']}={f['kind']}" for f in self.failures))
        return self.complete

    def summary(self) -> Optional[str]:
        return None if self.complete else "; ".join(f"{f['probe']} ({f['kind']})" for f in self.failures)
