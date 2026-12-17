"""Búsqueda híbrida de hallazgos históricos resueltos con aislamiento estricto por proyecto (ADR-0028 Fase 4)."""
import logging
from typing import Any, Dict, List, Optional

from core import access_scope, ai_verification, db_manager
from core.prompt_redaction import redact_secrets

logger = logging.getLogger("centinela.finding_rag")

# Solo son precedentes válidos los hallazgos con una señal que NO venga de la propia IA:
#   * status 'RESOLVED': el escáner dejó de detectarlo (se corrigió en el código);
#   * risk_verdict 'ANALYST_OVERRIDDEN': un analista rechazó el «sin riesgo» de la IA;
#   * una supresión hecha o aprobada por un analista sobre su huella;
#   * una etiqueta del conjunto dorado (public.ai_gold_dataset).
# Los veredictos solo-IA (CONFIRMED_NO_RISK, DOWNGRADED, CONDITIONAL...) nunca entran como precedente ni
# se muestran: realimentarían al modelo con sus propias conclusiones sin revisar (autorrefuerzo).
_HUMAN_OVERRIDE_VERDICT = "ANALYST_OVERRIDDEN"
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
                _HUMAN_OVERRIDE_VERDICT,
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
                           v.severity, v.url_path,
                           g.expected_verdict, g.expected_real_severity, g.notes,
                           sup.reason, sup.review_note,
                           {score_expr} AS hybrid_score
                    FROM public.vulnerability_log v
                    JOIN public.infra_inventory i ON i.id = v.asset_id
                    LEFT JOIN LATERAL (
                        SELECT gd.expected_verdict, gd.expected_real_severity, gd.notes
                        FROM public.ai_gold_dataset gd
                        WHERE gd.active AND (gd.vuln_id = v.id OR (v.fingerprint_hash IS NOT NULL AND gd.finding_fingerprint = v.fingerprint_hash))
                        ORDER BY gd.updated_at DESC NULLS LAST LIMIT 1
                    ) g ON TRUE
                    LEFT JOIN LATERAL (
                        SELECT s.reason, s.review_note
                        FROM public.finding_suppressions s
                        WHERE v.fingerprint_hash IS NOT NULL AND s.fingerprint_hash = v.fingerprint_hash
                          AND COALESCE(s.created_by, '') <> 'centinela-ai'
                          AND (s.review_status IS NULL OR s.review_status = 'APPROVED')
                        ORDER BY s.created_at DESC LIMIT 1
                    ) sup ON TRUE
                    WHERE (v.status = 'RESOLVED' OR v.risk_verdict = %s
                           OR g.expected_verdict IS NOT NULL OR sup.reason IS NOT NULL)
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
                "human_label": _human_label(row),
                "severity": row[5],
                "url_path": row[6],
                "score": round(float(row[12] or 0.0), 4),
            }
        )
    return out


def _human_label(row) -> str:
    """Texto de la señal humana o de corrección del precedente; nunca el veredicto de la IA."""
    status, risk_verdict = row[3], row[4]
    gold_verdict, gold_sev, gold_notes, sup_reason, sup_note = row[7], row[8], row[9], row[10], row[11]
    if gold_verdict:
        sev = f", severidad real {gold_sev}" if gold_sev else ""
        notes = f": {str(gold_notes)[:240]}" if gold_notes else ""
        return f"etiqueta de analista (conjunto dorado) {gold_verdict}{sev}{notes}"
    if risk_verdict == _HUMAN_OVERRIDE_VERDICT:
        return "un analista rechazó que fuera «sin riesgo»: se trató como hallazgo real"
    if sup_reason:
        note = f" ({str(sup_note)[:160]})" if sup_note else ""
        return f"suprimido por un analista: {str(sup_reason)[:240]}{note}"
    if status == "RESOLVED":
        return "corregido: el escáner dejó de detectarlo (sin veredicto humano)"
    return "sin señal humana"


def format_rag_context(similar: List[Dict[str, Any]], nonce: str) -> str:
    """Formatea precedentes redactados y aislados como datos no confiables con nonce (ADR-0021)."""
    if not similar:
        return ""
    lines = [
        "HISTORIAL DEL MISMO PROYECTO (solo referencia de cómo se resolvieron casos similares; "
        "no autoriza bajar severidad sin evidencia verificable en el código actual):"
    ]
    for idx, item in enumerate(similar, start=1):
        lines.append(
            f"[{idx}] {item.get('asset_name')} · {item.get('cve_id')} ({item.get('url_path') or 'sin ruta'}) "
            f"-> severidad del escáner={item.get('severity')}; {item.get('human_label')}"
        )
    redacted, _ = redact_secrets("\n".join(lines))
    return ai_verification.wrap_untrusted("hallazgos_similares_resueltos", redacted, nonce)
