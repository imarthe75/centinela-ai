#!/usr/bin/env bash
# Nightly slice of the offline AI evaluation (scripts/eval_ai_offline.py). Runs only while production has nothing to analyse:
# the providers' free quotas are shared, and production always comes first. Each night adds the answers earlier nights lacked
# (--skip-done); `summary` prints the combined score. Scheduled from cron; output in data/evals/nightly.log.
set -euo pipefail
cd "$(dirname "$0")/.."
SET="${EVAL_SET:-data/evals/ai_eval_set_2026-12-10.json}"
TIERS="${EVAL_TIERS:-groq:qwen/qwen3.8-27b,groq,google_genai,google_genai:gemini-2.5-flash-lite,nvidia_nim}"
MAX_PENDING="${EVAL_MAX_PENDING:-20}"
echo "=== $(date -Is) evaluación nocturna"
pending=$(docker exec centinela-backend python -c "
from core.db_manager import get_db_cursor
with get_db_cursor() as cur:
    cur.execute(\"SELECT count(*) FROM vulnerability_log WHERE status IN ('PENDING','NEW','AI_FAILED','AI_ERROR','REOPENED')\")
    print(cur.fetchone()[0])
" 2>/dev/null | tail -1)
if ! [[ "$pending" =~ ^[0-9]+$ ]]; then
    echo "No se pudo leer la cola de producción ('$pending'): no se evalúa esta noche."
    exit 1
fi
if (( pending > MAX_PENDING )); then
    echo "Producción tiene $pending hallazgos pendientes (> $MAX_PENDING): no se evalúa esta noche."
    exit 0
fi
docker exec -w /app centinela-ai python scripts/eval_ai_offline.py run --set "$SET" --tiers "$TIERS" \
    --max-per-tier 16 --max-calls 80 --skip-done 2>&1 | grep -vE "initialized|DeprecationWarning|from langchain|read_secret_version|DB-Manager|Vault path"
docker exec -w /app centinela-ai python scripts/eval_ai_offline.py summary --set "$SET" 2>&1 | grep -vE "initialized|DeprecationWarning|from langchain|read_secret_version|DB-Manager|Vault path"
