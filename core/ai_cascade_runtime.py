"""Runtime de cascada de IA: pool perezoso, deadline estricto, cooldown y registro de uso (ADR-0027)."""
import atexit
import concurrent.futures
import os
import threading
import time
from typing import Dict, Optional

from core import db_manager

MAX_PROMPT_CHARS = int(os.getenv("AI_MAX_PROMPT_CHARS", "24000"))

_cascade_executor = None
_cascade_executor_lock = threading.Lock()
_tier_cooldown: Dict[str, float] = {}
_cascade_state = {"all_unavailable": False, "last_label": None}
_usage_prune_counter = {"n": 0}


def shutdown_cascade_executor() -> None:
    global _cascade_executor
    with _cascade_executor_lock:
        if _cascade_executor is not None:
            _cascade_executor.shutdown(wait=False, cancel_futures=True)
            _cascade_executor = None


def get_cascade_executor() -> concurrent.futures.ThreadPoolExecutor:
    global _cascade_executor
    if _cascade_executor is None:
        with _cascade_executor_lock:
            if _cascade_executor is None:
                _cascade_executor = concurrent.futures.ThreadPoolExecutor(
                    max_workers=16, thread_name_prefix="ai-cascade"
                )
                atexit.register(shutdown_cascade_executor)
    return _cascade_executor


def call_with_hard_deadline(fn, timeout_s: float, provider_name: str):
    """Ejecuta `fn()` con un límite estricto por tiempo de reloj independiente del cliente HTTP."""
    future = get_cascade_executor().submit(fn)
    try:
        return future.result(timeout=timeout_s)
    except concurrent.futures.TimeoutError:
        raise TimeoutError(
            f"{provider_name} exceeded hard {timeout_s}s wall-clock deadline "
            "(client-level timeout did not fire -- likely a keep-alive/heartbeat trickle)"
        )


def cooldown_seconds(err_text) -> int:
    t = str(err_text).lower()
    if any(x in t for x in (
        "reduce the length", "context length", "context window", "maximum context",
        "max_tokens must be", "input is too long", "prompt is too long",
    )):
        return 0
    if any(x in t for x in ("per day", "tpd", "rpd", "daily", "allocation", "neurons", "free-models-per-day")):
        return 3600
    if any(x in t for x in ("per minute", "tpm", "rpm", "request too large", "too many requests")):
        return 60
    if any(x in t for x in ("429", "rate limit", "resource_exhausted", "quota")):
        return 900
    if any(x in t for x in ("timed out", "timeout", "exceeded hard", "503", "unavailable", "overloaded")):
        return 180
    if any(x in t for x in (
        # 410 Gone: the provider withdrew the model (NVIDIA NIM, 2026-11-20): retrying every 2 minutes cannot help
        "401", "403", "404", "error code: 410", "invalid api key", "invalid_api_key", "incorrect api key",
        "api key not valid", "api_key_invalid", "not found", "unauthorized", "payment",
    )):
        return 1800
    return 120


def record_ai_usage(
    label: str,
    ok: bool,
    usage: dict,
    started_at: float,
    error_text: Optional[str] = None,
    error_kind: Optional[str] = None,
    cooldown_secs: Optional[int] = None,
    default_models: Optional[Dict[str, str]] = None,
    verdict: Optional[str] = None,
    cache_hit: bool = False,
) -> None:
    """Registra una fila en `ai_provider_usage` para la vista Tokens IA y evaluación continua sin romper la cascada."""
    try:
        if error_kind is None and not ok:
            error_kind = (
                "quota_day" if cooldown_secs == 3600 else "quota_minute" if cooldown_secs == 60
                else "quota" if cooldown_secs == 900 else "timeout" if cooldown_secs == 180
                else "auth" if cooldown_secs == 1800 else "error"
            )
        model = label.split(":", 1)[1] if ":" in label else (default_models or {}).get(label)
        from core.ai_call_context import current_meta as _ai_call_meta
        meta = _ai_call_meta()
        purpose = meta.get("purpose")
        vuln_id = meta.get("vuln_id")
        prompt_version = meta.get("prompt_version")
        prompt_hash = meta.get("prompt_hash")
        resolved_verdict = verdict or ("OK" if ok else (error_kind or "ERROR"))
        with db_manager.get_db_cursor() as cur:
            cur.execute(
                """INSERT INTO public.ai_provider_usage
                   (tier, model, ok, prompt_tokens, completion_tokens, latency_ms, error_kind, error_text, cooldown_until,
                    purpose, vuln_id, prompt_version, prompt_hash, verdict, cache_hit)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,
                           CASE WHEN %s::int IS NULL THEN NULL ELSE NOW() + (%s::int * INTERVAL '1 second') END,
                           %s, %s::uuid, %s, %s, %s, %s)""",
                (
                    label, model, ok, usage.get("prompt"), usage.get("completion"),
                    int((time.time() - started_at) * 1000), error_kind,
                    (error_text or "")[:500] or None, cooldown_secs, cooldown_secs,
                    purpose, vuln_id, prompt_version, prompt_hash, resolved_verdict, bool(cache_hit),
                ),
            )
            _usage_prune_counter["n"] += 1
            if _usage_prune_counter["n"] % 200 == 0:
                cur.execute("DELETE FROM public.ai_provider_usage WHERE ts < NOW() - INTERVAL '30 days'")
    except Exception:
        import traceback
        traceback.print_exc()
        print(f"⚠️ [Centinela-AI] could not record AI usage for tier {label}")


def cascade_all_unavailable() -> bool:
    return _cascade_state["all_unavailable"]
