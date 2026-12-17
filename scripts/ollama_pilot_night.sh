#!/usr/bin/env bash
# One-night pilot of a LOCAL model (Ollama, CPU only) against the same frozen evaluation set as the cloud providers
# (scripts/eval_ai_offline.py). Owner-approved 2026-12-10 as a single test: the model is an evaluation-only tier, never part of
# the production cascade, and everything it brought (model, container, image) is removed at the end, also on failure.
# Limits: 6 CPUs and 8 GB RAM for the container, no published port, new calls stop after EVAL_TIME_BUDGET_MIN minutes and a hard
# kill after 4 h. Scored answers are saved after each one in data/evals/ai_eval_run_*.json; output in data/evals/ollama_pilot.log.
set -uo pipefail
cd "$(dirname "$0")/.."
NAME=centinela-ollama-pilot
IMAGE=ollama/ollama:latest
MODEL="${OLLAMA_PILOT_MODEL:-qwen3.5:9b}"
SET="${EVAL_SET:-data/evals/ai_eval_set_2026-12-10.json}"
BUDGET_MIN="${EVAL_TIME_BUDGET_MIN:-220}"
STORE="$PWD/data/ollama-pilot"
FILTER="initialized|DeprecationWarning|from langchain|read_secret_version|DB-Manager|Vault path"

cleanup() {
    echo "=== $(date -Is) limpieza: modelo, contenedor e imagen"
    docker exec "$NAME" sh -c 'rm -rf /root/.ollama/*' 2>/dev/null || true
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker rmi "$IMAGE" >/dev/null 2>&1 || echo "aviso: no se pudo borrar la imagen $IMAGE"
    rmdir "$STORE" 2>/dev/null || echo "aviso: $STORE no quedó vacío"
    df -h / | tail -1
}
trap cleanup EXIT

echo "=== $(date -Is) piloto Ollama ($MODEL) · carga: $(cut -d' ' -f1-3 /proc/loadavg)"
if ! docker inspect "$NAME" >/dev/null 2>&1; then
    mkdir -p "$STORE"
    docker run -d --name "$NAME" --network aura-network --cpus 6 --memory 8g -v "$STORE:/root/.ollama" "$IMAGE" >/dev/null || exit 1
fi
docker start "$NAME" >/dev/null || exit 1
for _ in $(seq 1 30); do
    docker exec "$NAME" ollama list >/dev/null 2>&1 && break
    sleep 2
done
docker exec "$NAME" ollama list | grep -q "^$MODEL " || docker exec "$NAME" ollama pull "$MODEL" >/dev/null || exit 1

docker exec -w /app centinela-ai timeout 14400 python scripts/eval_ai_offline.py run --set "$SET" \
    --tiers "ollama:$MODEL" --ollama-url "http://$NAME:11434" --ollama-model "$MODEL" \
    --max-per-tier 40 --max-calls 40 --time-budget-min "$BUDGET_MIN" --skip-done 2>&1 | grep -vE "$FILTER"
echo "=== $(date -Is) fin de la corrida · carga: $(cut -d' ' -f1-3 /proc/loadavg)"
docker exec -w /app centinela-ai python scripts/eval_ai_offline.py summary --set "$SET" 2>&1 | grep -vE "$FILTER"
