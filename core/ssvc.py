"""Árbol de decisión determinista SSVC (Stakeholder-Specific Vulnerability Categorization, ADR-0027).

Complementa el Risk Score numérico (`core.deduplication_engine.calculate_centinela_risk_score`) con
una decisión accionable categórica (`ACT`, `ATTEND`, `TRACK_STAR`, `TRACK`) derivada de señales
objetivas: CISA KEV, probabilidad EPSS, severidad efectiva, alcanzabilidad y criticidad del activo.
No consume cuotas de LLM y nunca sobrescribe la severidad cruda del escáner.
"""
from typing import Any, Dict, Optional

SSVC_PRIORITY = {"ACT": 4, "ATTEND": 3, "TRACK_STAR": 2, "TRACK": 1}

_AUTOMATABLE_ENGINES = {
    "nuclei", "zap", "wstg-perimeter", "ffuf", "api-fuzz", "sca-native",
    "sast-native", "semgrep", "authz-static", "authz-dast", "trivy-config",
    "secrets", "trufflehog",
}


_VALID_SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "INFORMATIONAL"})


def _norm_severity(value: Optional[str]) -> str:
    s = str(value or "MEDIUM").strip().upper()
    if s in _VALID_SEVERITIES:
        return "INFO" if s == "INFORMATIONAL" else s
    return "MEDIUM"


def _norm_criticality(value: Optional[str]) -> str:
    s = str(value or "medium").strip().lower()
    if s in ("critical", "high", "essential", "alta", "critica", "crítica"):
        return "essential"
    if s in ("low", "baja", "minimal"):
        return "minimal"
    return "supportive"


def evaluate_ssvc(
    is_cisa_kev: bool,
    epss_score: float,
    effective_severity: str,
    cve_id: str = "",
    scan_engine: str = "",
    asset_criticality: str = "medium",
    reachability_status: str = "UNKNOWN",
) -> Dict[str, str]:
    """Evalúa un hallazgo mediante el árbol SSVC determinista.

    Retorna dict con `decision` (`ACT` | `ATTEND` | `TRACK_STAR` | `TRACK`), los cuatro puntos de
    decisión (`exploitation`, `automatability`, `technical_impact`, `mission_prevalence`) y `rationale`.
    """
    sev = _norm_severity(effective_severity)
    epss = max(0.0, min(1.0, float(epss_score or 0.0)))
    kev = bool(is_cisa_kev)
    reach = str(reachability_status or "UNKNOWN").strip().upper()
    engine = str(scan_engine or "").strip().lower()
    cve_u = str(cve_id or "").strip().upper()
    prevalence = _norm_criticality(asset_criticality)

    if kev:
        exploitation = "active"
    elif epss >= 0.50 or (epss >= 0.10 and sev == "CRITICAL"):
        exploitation = "poc"
    else:
        exploitation = "none"

    automatable = (
        sev in ("CRITICAL", "HIGH")
        and reach != "UNREACHABLE"
        and (engine in _AUTOMATABLE_ENGINES or "CVE-" in cve_u or epss >= 0.10)
    )
    automatability = "yes" if automatable else "no"

    technical_impact = (
        "total"
        if (sev == "CRITICAL" or (sev == "HIGH" and reach != "UNREACHABLE"))
        else "partial"
    )

    if exploitation == "active":
        if technical_impact == "total" or automatability == "yes" or prevalence == "essential":
            decision = "ACT"
        else:
            decision = "ATTEND"
    elif exploitation == "poc":
        if technical_impact == "total" and prevalence == "essential" and automatability == "yes":
            decision = "ACT"
        elif technical_impact == "total" or (automatability == "yes" and prevalence == "essential"):
            decision = "ATTEND"
        else:
            decision = "TRACK_STAR"
    else:
        if (
            technical_impact == "total"
            and automatability == "yes"
            and prevalence == "essential"
            and sev == "CRITICAL"
            and reach != "UNREACHABLE"
        ):
            decision = "ATTEND"
        elif technical_impact == "total" or (sev == "HIGH" and prevalence == "essential" and reach != "UNREACHABLE"):
            decision = "TRACK_STAR"
        else:
            decision = "TRACK"

    reasons = [
        f"explotación={exploitation}" + (" (CISA KEV)" if kev else (f" (EPSS={epss:.2f})" if epss > 0 else "")),
        f"automatizable={automatability}",
        f"impacto={technical_impact} (sev={sev})",
        f"misión={prevalence}",
    ]
    if reach == "UNREACHABLE":
        reasons.append("alcanzabilidad=UNREACHABLE")

    return {
        "decision": decision,
        "exploitation": exploitation,
        "automatability": automatability,
        "technical_impact": technical_impact,
        "mission_prevalence": prevalence,
        "rationale": "; ".join(reasons),
    }


def ssvc_priority(decision: Optional[str]) -> int:
    return SSVC_PRIORITY.get(str(decision or "TRACK").upper(), 1)
