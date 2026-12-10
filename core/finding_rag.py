"""Búsqueda híbrida de hallazgos históricos resueltos con aislamiento estricto por proyecto (ADR-0028 Fase 4)."""
import logging
from typing import Any, Dict, List, Optional

from core import access_scope, ai_verification, db_manager
from core.prompt_redaction import redact_secrets

logger = logging.getLogger("centinela.finding_rag")

_RESOLVED_STATUSES = ["RESOLVED", "FIXED", "CLOSED", "FALSE_POSITIVE", "ACCEPTED_RISK"]
_REVIEWED_VERDICTS = ["CONFIRMED_NO_RISK", "DOWNGRADED", "ANALYST_OVERRIDDEN"]
_PG_TRGM_AVAILABLE: Optional[bool] = None


def derive_project_scope(vuln: Dict[str, Any], explicit_scope: Any = None) -> Optional[List[str]]:
    """Determina el alcance de proyecto para RAG (fail-closed: [] si no hay proyecto identificable)."""
    if explicit_scope is not None:
        if explicit_scope is access_scope.UNRESTRICTED:
            # Even when an admin caller has UNRESTRICTED UI scope, RAG cross-tenant mixing
            # must be scoped to the target finding's own project whenever possible.
            pass
        elif isinstance(explicit_scope, (list, tuple, set)):
            cleaned = [str(x).strip().rstrip("/") for x in explicit_scope if str(x or "").strip()]
            return cleaned
        else:
            return []

    asset_name = str((vuln or {}).get("asset_name") or "").strip().rstrip("/")
    if not asset_name:
        return []
    base = asset_name.split("@", 1)[0].strip().rstrip("/")
    slash_count = base.count("/")
    if slash_count >= 2:
        prefix = base.rsplit("/", 1)[0].strip()
    elif slash_count == 1:
        prefix = base.split("/", 1)[0].strip()
    else:
        prefix = base
    return [prefix] if prefix else []


def _has_pg_trgm(cur) -> bool:
    global _PG_TRGM_AVAILABLE
    if _PG_TRGM_AVAILABLE is not None:
        return _PG_TRGM_AVAILABLE
    try:
        cur.execute("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm')")
        _PG_TRGM_AVAILABLE = bool(cur.fetchone()[0])
    except Exception:
        logger.error("No se pudo comprobar disponibilidad de pg_trgm", exc_info=True)
        _PG_TRGM_AVAILABLE = False
    return _PG_TRGM_AVAILABLE


def retrieve_similar_resolved_findings(
    vuln: Dict[str, Any],
    *,
    scope: Any = None,
    limit: int = 3,
) -> List[Dict[str, Any]]:
    """Recupera precedentes históricos resueltos/revisados del MISMO proyecto (fail-closed ADR-0019)."""
    effective_scope = derive_project_scope(vuln, explicit_scope=scope)
    if not effective_scope:
        return []

    scope_sql, scope_params = access_scope.sql_filter("i.asset_name", effective_scope)
    if " AND FALSE" in scope_sql or not scope_sql:
        return []

    cve_id = str(vuln.get("cve_id") or "").strip()
    url_path = str(vuln.get("url_path") or "").strip()
    desc = str(vuln.get("description") or "").strip()
    query_text = " ".join(part for part in (cve_id, url_path, desc[:350]) if part).strip()[:500]
    current_id = str(vuln.get("id")) if vuln.get("id") else None
    top_k = max(1, min(int(limit or 3), 5))

    try:
        with db_manager.get_db_cursor() as cur:
            use_trgm = _has_pg_trgm(cur) and bool(desc[:300].strip())
            if use_trgm:
                score_expr = (
                    "(COALESCE(ts_rank_cd(v.search_tsv, plainto_tsquery('spanish', %s)), 0.0)"
                    " + COALESCE(similarity(left(COALESCE(v.description, ''), 1000), %s), 0.0)"
                    " + CASE WHEN upper(v.cve_id) = upper(%s) THEN 1.0 ELSE 0.0 END)"
                )
                score_params: List[Any] = [query_text, desc[:300], cve_id]
            else:
                score_expr = (
                    "(COALESCE(ts_rank_cd(v.search_tsv, plainto_tsquery('spanish', %s)), 0.0)"
                    " + CASE WHEN upper(v.cve_id) = upper(%s) THEN 1.0 ELSE 0.0 END)"
                )
                score_params = [query_text, cve_id]

            match_pred = (
                "(upper(v.cve_id) = upper(%s) OR "
                "(%s <> '' AND v.search_tsv @@ plainto_tsquery('spanish', %s)))"
            )
            params: List[Any] = [
                *score_params,
                _RESOLVED_STATUSES,
                _REVIEWED_VERDICTS,
                current_id,
                current_id,
                cve_id,
                query_text,
                query_text,
                *scope_params,
                top_k,
            ]
            cur.execute(
                f"""SELECT v.id::text, i.asset_name, v.cve_id, v.status, v.risk_verdict,
                           v.real_severity, v.severity, v.url_path, v.executive_summary,
                           v.business_impact, v.fix_patch,
                           {score_expr} AS hybrid_score
                    FROM public.vulnerability_log v
                    JOIN public.infra_inventory i ON i.id = v.asset_id
                    WHERE (v.status = ANY(%s) OR v.risk_verdict = ANY(%s))
                      AND (%s::text IS NULL OR v.id::text != %s)
                      AND {match_pred}
                      {scope_sql}
                    ORDER BY hybrid_score DESC, v.detected_at DESC
                    LIMIT %s""",
                tuple(params),
            )
            rows = cur.fetchall()
    except Exception:
        logger.error("Error recuperando precedentes RAG para %s", cve_id, exc_info=True)
        return []

    out: List[Dict[str, Any]] = []
    for row in rows:
        out.append(
            {
                "id": row[0],
                "asset_name": row[1],
                "cve_id": row[2],
                "status": row[3],
                "risk_verdict": row[4],
                "real_severity": row[5],
                "severity": row[6],
                "url_path": row[7],
                "executive_summary": (row[8] or "")[:320],
                "business_impact": (row[9] or "")[:240],
                "fix_patch": (row[10] or "")[:400],
                "score": round(float(row[11] or 0.0), 4),
            }
        )
    return out


def format_rag_context(similar: List[Dict[str, Any]], nonce: str) -> str:
    """Formatea precedentes redactados y aislados como datos no confiables con nonce (ADR-0021)."""
    if not similar:
        return ""
    lines = [
        "HISTORIAL DEL MISMO PROYECTO (solo referencia de cómo se resolvieron casos similares; "
        "no autoriza bajar severidad sin evidencia verificable en el código actual):"
    ]
    for idx, item in enumerate(similar, start=1):
        verdict = item.get("risk_verdict") or item.get("status") or "RESUELTO"
        summary = item.get("executive_summary") or item.get("business_impact") or ""
        lines.append(
            f"[{idx}] {item.get('asset_name')} · {item.get('cve_id')} ({item.get('url_path') or 'sin ruta'}) "
            f"-> estado={item.get('status')}, veredicto={verdict}, severidad_real={item.get('real_severity') or item.get('severity')}\n"
            f"    Resumen previo: {summary}"
        )
    redacted, _ = redact_secrets("\n".join(lines))
    return ai_verification.wrap_untrusted("hallazgos_similares_resueltos", redacted, nonce)
