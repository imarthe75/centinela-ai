"""Esquemas Pydantic v2 para salidas estructuradas de correlación IA (ADR-0028 Fase 2)."""
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator


class CorrelationVerdictSchema(BaseModel):
    """Contrato estructurado para respuestas de análisis y remediación de hallazgos."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    riesgo_detectado: Optional[str] = Field(
        default=None,
        description="Nombre claro y didáctico de la vulnerabilidad en español.",
    )
    nivel_severidad: Optional[str] = Field(
        default=None,
        description="Severidad reportada por el escáner (Bajo/Medio/Alto/Crítico).",
    )
    severidad_real: Optional[str] = Field(
        default="",
        description="Veredicto del riesgo real del caso concreto (Nulo/Bajo/Medio/Alto/Crítico).",
    )
    depende_de_supuesto: Optional[bool] = Field(
        default=None,
        description="True solo si el veredicto depende de una condición no verificable en el código.",
    )
    referencias_evidencia: List[str] = Field(
        default_factory=list,
        description="Rutas archivo:línea verificables que respaldan una baja de severidad.",
    )
    evidencia_tecnica: Optional[str] = Field(
        default="",
        description="Extracto o detalle técnico del recurso afectado.",
    )
    impacto_negocio: Optional[str] = Field(
        default="Sin análisis de impacto disponible.",
        description="Consecuencia operacional, de fuga o reputacional en lenguaje comprensible.",
    )
    accion_remediacion: Optional[str] = Field(
        default="Sin pasos de remediación disponibles.",
        description="Pasos concretos de remediación.",
    )
    remediation_script: Optional[str] = Field(
        default="# Sin script de remediación",
        description="Script bash autónomo e idempotente para infraestructura.",
    )
    fix_patch: Optional[str] = Field(
        default="",
        description="Diff unificado aplicable con git apply o cadena vacía.",
    )
    can_automate: Optional[bool] = Field(
        default=None,
        description="Indica si existe parche o script automatizable.",
    )

    @field_validator("referencias_evidencia", mode="before")
    @classmethod
    def _coerce_evidence_refs(cls, value: Any) -> List[str]:
        if value is None:
            return []
        if isinstance(value, str):
            text = value.strip()
            return [text] if text and text.lower() not in ("none", "null", "n/a") else []
        if isinstance(value, list):
            out = []
            for item in value:
                s = str(item or "").strip()
                if s and s.lower() not in ("none", "null", "n/a"):
                    out.append(s)
            return out
        return []

    @field_validator("depende_de_supuesto", "can_automate", mode="before")
    @classmethod
    def _coerce_optional_bool(cls, value: Any) -> Optional[bool]:
        if value is None or value == "":
            return None
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            low = value.strip().lower()
            if low in ("true", "1", "yes", "sí", "si"):
                return True
            if low in ("false", "0", "no"):
                return False
            if low in ("null", "none", "n/a"):
                return None
        raise ValueError(f"valor booleano inválido: {value!r}")


CORRELATION_JSON_SCHEMA: Dict[str, Any] = CorrelationVerdictSchema.model_json_schema()

_ALIAS_GROUPS = {
    "riesgo_detectado": ("riesgo_detectado", "vulnerability_name", "risk", "title", "name"),
    "evidencia_tecnica": ("evidencia_tecnica", "technical_evidence", "evidence", "details"),
    "nivel_severidad": ("nivel_severidad", "severity_level", "severity"),
    "severidad_real": ("severidad_real", "real_severity"),
    "impacto_negocio": ("impacto_negocio", "business_impact", "impact"),
    "accion_remediacion": ("accion_remediacion", "remediation_steps", "steps", "solution"),
    "remediation_script": ("remediation_script", "script", "bash_script"),
    "fix_patch": ("fix_patch", "patch", "diff"),
    "referencias_evidencia": ("referencias_evidencia", "evidence_refs"),
}


def extract_json_candidate(raw_text: str) -> str:
    """Extrae el bloque JSON desde fences markdown o llaves externas si existe."""
    content = (raw_text or "").strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", content, re.DOTALL)
    if fence_match:
        return fence_match.group(1).strip()
    json_match = re.search(r"(\{.*\})", content, re.DOTALL)
    if json_match:
        return json_match.group(1).strip()
    return content


def _normalize_aliases(raw: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(raw)
    for canonical, keys in _ALIAS_GROUPS.items():
        if canonical in out and out[canonical] not in (None, "", "null", "None", "N/A"):
            continue
        for k in keys:
            val = out.get(k)
            if val is not None and str(val).strip() not in ("", "null", "None", "N/A"):
                out[canonical] = val
                break
    return out


def parse_and_validate_verdict(raw_text: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Parsea y valida la respuesta JSON de IA con Pydantic v2.

    Retorna `(dict_normalizado, None)` si es válida, o `(None, motivo_error)` si falla.
    """
    candidate = extract_json_candidate(raw_text)
    if not candidate:
        return None, "respuesta vacía"
    try:
        parsed = json.loads(candidate, strict=False)
    except json.JSONDecodeError as exc:
        return None, f"json inválido: {exc}"
    if not isinstance(parsed, dict):
        return None, "la respuesta JSON no es un objeto"
    if "error" in parsed and parsed.get("error"):
        return None, f"respuesta contiene error: {parsed.get('error')}"
    normalized = _normalize_aliases(parsed)
    try:
        model = CorrelationVerdictSchema.model_validate(normalized)
    except ValidationError as exc:
        return None, f"esquema inválido: {exc.errors()[0].get('msg', str(exc))}"
    data = model.model_dump()
    has_substance = bool(
        (data.get("riesgo_detectado") or "").strip()
        or ((data.get("remediation_script") or "").strip() not in ("", "# Sin script de remediación"))
        or (data.get("fix_patch") or "").strip()
    )
    if not has_substance:
        return None, "respuesta sin riesgo_detectado, remediation_script ni fix_patch"
    return data, None
