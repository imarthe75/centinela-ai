"""Caché determinística de análisis y veredictos IA (Valkey + PostgreSQL, ADR-0028 Fase 2)."""
import hashlib
import json
import logging
import os
from typing import Any, Dict, Optional

from core import db_manager

logger = logging.getLogger("centinela.ai_verdict_cache")

_VALKEY_PREFIX = "centinela:ai_verdict:"
DEFAULT_TTL_SECONDS = int(os.getenv("AI_VERDICT_CACHE_TTL_SECONDS", str(7 * 24 * 3600)))


def _get_valkey():
    """Conexión Valkey perezosa para la caché de veredictos (None si no está disponible o en ejecución de pruebas)."""
    if os.getenv("CENTINELA_TEST_RUN") == "1":
        return None
    try:
        import redis
        return redis.Redis(
            host=os.getenv("VALKEY_HOST", "valkey"),
            port=int(os.getenv("VALKEY_PORT", "6379")),
            db=int(os.getenv("VALKEY_DB", "0")),
            decode_responses=True,
            socket_connect_timeout=1.5,
            socket_timeout=1.5,
        )
    except Exception:
        logger.error("No se pudo inicializar cliente Valkey para caché de veredictos IA", exc_info=True)
        return None


def compute_prompt_hash(*parts: Any) -> str:
    """Calcula SHA-256 determinístico sobre componentes estables del prompt (sin nonce aleatorio)."""
    payload = json.dumps([str(p or "") for p in parts], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_cache_key(
    finding_fingerprint: str,
    prompt_version: str,
    prompt_hash: str,
    rule_id: str,
    severity: str,
    asset_type: str,
) -> str:
    """Construye la clave SHA-256 determinística del hallazgo + versión y hash de prompt."""
    canonical = json.dumps(
        {
            "fp": (finding_fingerprint or "").strip(),
            "pv": (prompt_version or "").strip(),
            "ph": (prompt_hash or "").strip(),
            "rule": (rule_id or "").strip().upper(),
            "sev": (severity or "").strip().upper(),
            "atype": (asset_type or "").strip().upper(),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _is_cacheable(verdict_dict: Any) -> bool:
    """Rechaza respuestas condicionales, sospechosas de inyección, vacías o con parche no verificado."""
    if not isinstance(verdict_dict, dict) or not verdict_dict:
        return False
    if verdict_dict.get("injection_suspected"):
        return False
    if verdict_dict.get("error"):
        return False
    if verdict_dict.get("unverified_fix_patch"):
        return False
    if verdict_dict.get("ai_depends_on_assumption") is True:
        return False
    real_sev = str(verdict_dict.get("ai_real_severity") or verdict_dict.get("severidad_real") or "").strip().upper()
    risk_verdict = str(verdict_dict.get("risk_verdict") or verdict_dict.get("verdict") or "").strip().upper()
    if real_sev == "CONDITIONAL" or risk_verdict == "CONDITIONAL":
        return False
    return bool(verdict_dict.get("executive_summary"))


def get_cached_verdict(cache_key: str) -> Optional[Dict[str, Any]]:
    """Consulta Valkey y luego PostgreSQL (`ai_verdict_cache`) respetando vigencia."""
    if not cache_key:
        return None
    vk = _get_valkey()
    if vk is not None:
        try:
            raw = vk.get(_VALKEY_PREFIX + cache_key)
            if raw:
                parsed = json.loads(raw)
                if _is_cacheable(parsed):
                    try:
                        with db_manager.get_db_cursor() as cur:
                            cur.execute(
                                "UPDATE public.ai_verdict_cache SET hit_count = hit_count + 1 WHERE cache_key = %s",
                                (cache_key,),
                            )
                    except Exception:
                        logger.error("No se pudo incrementar hit_count en PostgreSQL", exc_info=True)
                    return parsed
        except Exception:
            logger.error("Error leyendo caché de veredicto en Valkey", exc_info=True)

    try:
        with db_manager.get_db_cursor() as cur:
            cur.execute(
                """SELECT verdict_json, GREATEST(60, EXTRACT(EPOCH FROM (expires_at - NOW()))::int)
                   FROM public.ai_verdict_cache
                   WHERE cache_key = %s AND expires_at > NOW()""",
                (cache_key,),
            )
            row = cur.fetchone()
            if not row:
                return None
            payload, rem_ttl = row[0], int(row[1] or DEFAULT_TTL_SECONDS)
            if isinstance(payload, str):
                payload = json.loads(payload)
            if not _is_cacheable(payload):
                return None
            cur.execute(
                "UPDATE public.ai_verdict_cache SET hit_count = hit_count + 1 WHERE cache_key = %s",
                (cache_key,),
            )
        if vk is not None:
            try:
                vk.set(_VALKEY_PREFIX + cache_key, json.dumps(payload, ensure_ascii=False), ex=rem_ttl)
            except Exception:
                logger.error("Error calentando Valkey desde ai_verdict_cache", exc_info=True)
        return payload
    except Exception:
        logger.error("Error consultando ai_verdict_cache en PostgreSQL", exc_info=True)
        return None


def store_cached_verdict(
    cache_key: str,
    prompt_version: str,
    prompt_hash: str,
    rule_id: str,
    provider_tier: Optional[str],
    verdict_dict: Dict[str, Any],
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
) -> bool:
    """Guarda en caché solo veredictos completos, no condicionales y libres de inyección."""
    if not cache_key or not _is_cacheable(verdict_dict):
        return False
    ttl = max(60, int(ttl_seconds or DEFAULT_TTL_SECONDS))
    payload_json = json.dumps(verdict_dict, ensure_ascii=False)
    try:
        with db_manager.get_db_cursor() as cur:
            cur.execute(
                """INSERT INTO public.ai_verdict_cache
                       (cache_key, prompt_version, prompt_hash, rule_id, provider_tier, verdict_json, hit_count, expires_at)
                   VALUES (%s, %s, %s, %s, %s, %s::jsonb, 0, NOW() + (%s * INTERVAL '1 second'))
                   ON CONFLICT (cache_key) DO UPDATE SET
                       prompt_version = EXCLUDED.prompt_version,
                       prompt_hash    = EXCLUDED.prompt_hash,
                       rule_id        = EXCLUDED.rule_id,
                       provider_tier  = EXCLUDED.provider_tier,
                       verdict_json   = EXCLUDED.verdict_json,
                       expires_at     = EXCLUDED.expires_at""",
                (cache_key, prompt_version, prompt_hash, rule_id, provider_tier, payload_json, ttl),
            )
    except Exception:
        logger.error("Error persistiendo ai_verdict_cache en PostgreSQL", exc_info=True)
        return False

    vk = _get_valkey()
    if vk is not None:
        try:
            vk.set(_VALKEY_PREFIX + cache_key, payload_json, ex=ttl)
        except Exception:
            logger.error("Error escribiendo caché de veredictos en Valkey", exc_info=True)
    return True


def invalidate_verdict_cache(
    prompt_version: Optional[str] = None,
    rule_id: Optional[str] = None,
) -> int:
    """Invalida entradas en PostgreSQL y Valkey filtrando opcionalmente por prompt_version o rule_id."""
    clauses = []
    params = []
    if prompt_version:
        clauses.append("prompt_version = %s")
        params.append(prompt_version)
    if rule_id:
        clauses.append("rule_id = %s")
        params.append(rule_id)
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    deleted_keys = []
    try:
        with db_manager.get_db_cursor() as cur:
            cur.execute(f"DELETE FROM public.ai_verdict_cache {where_sql} RETURNING cache_key", tuple(params))
            deleted_keys = [r[0] for r in cur.fetchall()]
    except Exception:
        logger.error("Error invalidando ai_verdict_cache en PostgreSQL", exc_info=True)
        return 0

    if deleted_keys:
        vk = _get_valkey()
        if vk is not None:
            try:
                vk.delete(*[_VALKEY_PREFIX + k for k in deleted_keys])
            except Exception:
                logger.error("Error eliminando claves invalidadas de Valkey", exc_info=True)
    return len(deleted_keys)
