#!/usr/bin/env python3
"""
Offline per-provider accuracy of the correlation prompt against HUMAN labels (ADR-0028, evaluation).

Production only tells us which tier answered first; it never shows whether another provider would have judged the same finding better.
This script sends the SAME prompt production builds (centinela.gather_prompt_context + build_correlation_prompt, data policy applied) to
every allowed tier on its own and scores each answer against the analyst's label.

Labels: the analyst's proyecto-a triage rules (scripts/eval_ai_verdicts.labelled_findings), classes "Vulnerabilidad" and "Falso positivo"
("Calidad" is neither a risk nor a false positive and is left out). They are RULE-level labels (a root cause), so a disagreement is a lead,
not proof; the report says so.

Two steps, so runs on different days or prompt versions compare the same findings:
  freeze  stratified sample (round-robin over root causes, both classes) -> data/evals/ai_eval_set_<date>.json (ids + labels only)
  run     builds each prompt, calls each tier, scores -> data/evals/ai_eval_run_<UTC timestamp>.json + printed table

Cost and safety:
  * every call is recorded in ai_provider_usage with purpose 'evaluation' (visible in Tokens IA, apart from production);
  * a tier whose last real attempt left a cooldown in the future is skipped (it would only burn quota production needs);
  * --max-calls caps the total provider calls of a run and --max-per-tier each provider (free daily quotas are production's too); --dry-run builds the prompts and shows the allowed tiers without calling;
  * RAG precedents are OFF by default (a precedent can carry a human label of the same rule: that would leak the answer);
  * read-only on findings: nothing is written to vulnerability_log; only usage rows are added.

Usage (inside centinela-ai, which has the provider clients and the repository clones):
  python scripts/eval_ai_offline.py freeze --per-class 20
  python scripts/eval_ai_offline.py run --set data/evals/ai_eval_set_2026-12-10.json [--tiers groq,mistral] [--max-calls 120] [--dry-run]
                                         [--skip-done]   (nightly: only what earlier runs did not answer)
  python scripts/eval_ai_offline.py summary --set data/evals/ai_eval_set_2026-12-10.json   (all runs combined)
"""
import argparse
import datetime as dt
import json
import os
import random
import statistics
import sys
import time
from collections import defaultdict

sys.path.insert(0, ".")

EVAL_DIR = os.path.join("data", "evals")
CLASSES = ("Vulnerabilidad", "Falso positivo")
_SEV_RANK = {"NULO": 0, "NINGUNO": 0, "NONE": 0, "INFO": 0, "INFORMATIVO": 0,
             "BAJO": 1, "BAJA": 1, "LOW": 1,
             "MEDIO": 2, "MEDIA": 2, "MEDIUM": 2, "MODERATE": 2,
             "ALTO": 3, "ALTA": 3, "HIGH": 3,
             "CRITICO": 4, "CRÍTICO": 4, "CRITICA": 4, "CRÍTICA": 4, "CRITICAL": 4}
SMALL_SAMPLE = 30


def sev_rank(value):
    """Rank of a severity written in Spanish or English; None when it cannot be read (counted apart, never guessed)."""
    text = str(value or "").strip().upper()
    if not text:
        return None
    return _SEV_RANK.get(text.split()[0].strip(".,;:()"))


def judge(label, scanner_sev, model_sev):
    """Outcome of one answer against the analyst's label.
    dismissed = the model says no real risk (Nulo); lowered = below the scanner's severity but not Nulo."""
    m, s = sev_rank(model_sev), sev_rank(scanner_sev)
    if m is None:
        return "unreadable"
    if m == 0:
        move = "dismissed"
    elif s is not None and m < s:
        move = "lowered"
    else:
        move = "kept"
    if label == "Vulnerabilidad":
        return {"dismissed": "false_dismissal", "lowered": "vuln_lowered", "kept": "vuln_kept"}[move]
    return {"dismissed": "fp_dismissed", "lowered": "fp_lowered", "kept": "fp_missed"}[move]


def stratified_sample(rows, per_class, seed):
    """Round-robin over root causes inside each class, so one noisy rule cannot fill the sample."""
    rnd = random.Random(seed)
    out = []
    for cls in CLASSES:
        by_cause = defaultdict(list)
        for r in rows:
            if r["analyst"] == cls:
                by_cause[(r["group"], r["cause"])].append(r)
        for items in by_cause.values():
            rnd.shuffle(items)
        causes = sorted(by_cause)
        rnd.shuffle(causes)
        picked = []
        while len(picked) < per_class and any(by_cause[c] for c in causes):
            for c in causes:
                if by_cause[c] and len(picked) < per_class:
                    picked.append(by_cause[c].pop())
        out.extend(picked)
    return out


def interleave(items):
    """V, FP, V, FP...: a run cut short by --max-per-tier / --max-calls still scores both classes evenly."""
    by = defaultdict(list)
    for it in items:
        by[it["label"]].append(it)
    out = []
    for i in range(max((len(v) for v in by.values()), default=0)):
        for cls in sorted(by):
            if i < len(by[cls]):
                out.append(by[cls][i])
    return out


def cmd_freeze(a):
    from core import db_manager
    from scripts.eval_ai_verdicts import labelled_findings
    with db_manager.get_db_cursor() as cur:
        rows = labelled_findings(cur, a.rules_created_by_prefix)
    sample = stratified_sample(rows, a.per_class, a.seed)
    items = [{"vuln_id": r["id"], "label": r["analyst"], "rule": r["rule"], "cause": r["cause"], "group": r["group"],
              "scanner_severity": r["sev_raw"]} for r in sample]
    os.makedirs(EVAL_DIR, exist_ok=True)
    path = a.out or os.path.join(EVAL_DIR, f"ai_eval_set_{dt.date.today().isoformat()}.json")
    payload = {"created_at": dt.datetime.now(dt.timezone.utc).isoformat(), "seed": a.seed, "per_class": a.per_class,
               "source": f"triage_rules created_by LIKE '{a.rules_created_by_prefix}%'", "items": items}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    counts = defaultdict(int)
    for it in items:
        counts[it["label"]] += 1
    print(f"Conjunto congelado: {path}  ({len(items)} hallazgos: " + ", ".join(f"{k} {v}" for k, v in counts.items()) +
          f"; {len({(i['group'], i['cause']) for i in items})} causas raíz)")


def _load_findings(ids):
    from psycopg2.extras import RealDictCursor
    from core import db_manager
    with db_manager.get_db_cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("""SELECT v.id, v.cve_id, v.severity, v.description, v.url_path, v.asset_id, i.asset_name, i.asset_type, i.endpoint,
                              v.finding_category, v.status AS prev_status, v.scan_engine, i.criticality, i.agent_id, v.fingerprint_hash
                       FROM public.vulnerability_log v JOIN public.infra_inventory i ON i.id = v.asset_id
                       WHERE v.id = ANY(%s::uuid[])""", (list(ids),))
        return {str(r["id"]): dict(r) for r in cur.fetchall()}


def _tiers_in_cooldown():
    """{tier: epoch seconds until which the tier is cooling down}, from the last real attempt of each tier (production's included)."""
    from core import db_manager
    with db_manager.get_db_cursor() as cur:
        cur.execute("""SELECT tier, EXTRACT(EPOCH FROM cooldown_until) FROM (
                           SELECT DISTINCT ON (tier) tier, cooldown_until FROM public.ai_provider_usage
                           WHERE NOT COALESCE(cache_hit, FALSE) AND COALESCE(error_kind, '') <> 'schema_invalid'
                           ORDER BY tier, ts DESC) t
                       WHERE cooldown_until > NOW()""")
        return {r[0]: float(r[1]) for r in cur.fetchall()}


def _ollama_tier(url, model, prompt, deadline_s):
    """Local model as an EVALUATION-ONLY tier (never in the production cascade). It runs on this host, so the data policy does not
    restrict it. JSON format and no 'thinking' (the production prompt asks for JSON; reasoning tokens would only cost CPU time)."""
    import requests

    def run(usage):
        r = requests.post(f"{url.rstrip('/')}/api/chat", timeout=deadline_s, json={
            "model": model, "stream": False, "think": False, "format": "json",
            "options": {"num_ctx": 8192, "num_predict": 1500, "temperature": 0},
            "messages": [{"role": "user", "content": prompt}],
        })
        r.raise_for_status()
        body = r.json()
        usage["prompt"], usage["completion"] = body.get("prompt_eval_count"), body.get("eval_count")
        return (body.get("message") or {}).get("content", "").strip()
    return (f"ollama:{model}", run, deadline_s + 30)


def _build_prompt(centinela, vuln, with_rag, ollama=None):
    """The production prompt for one finding: (prompt as sent, prompt hash, allowed tiers, excluded labels, data class)."""
    from core import ai_data_policy, ai_verdict_cache, ai_verification
    is_repo = str(vuln.get("asset_type") or "").upper() == "GITLAB-REPO"
    _ctx, code_block, facts = centinela.gather_prompt_context(vuln, is_repo)
    rag_items = []
    if with_rag:
        from core import finding_rag
        rag_items = finding_rag.retrieve_similar_resolved_findings(vuln, limit=3)
    nonce = ai_verification.make_nonce(vuln.get("description"), code_block, facts)
    prompt = centinela.build_correlation_prompt(vuln, is_repo_finding=is_repo, code_context_block=code_block,
                                                repo_facts_text=facts, rag_items=rag_items, prompt_nonce=nonce)
    # same normalisation as production's cache key, so a run can be joined with production rows of the same prompt
    prompt_hash = ai_verdict_cache.compute_prompt_hash(centinela.CORRELATION_PROMPT_VERSION, prompt.replace(nonce, "<NONCE>"))
    prompt = centinela.prepare_prompt_for_provider(prompt)
    tiers, excluded, data_class = ai_data_policy.filter_tiers(centinela._cascade_tiers(prompt, True), prompt)
    if ollama:
        tiers = tiers + [_ollama_tier(ollama["url"], ollama["model"], prompt, ollama["deadline"])]
    return prompt, prompt_hash, tiers, excluded, data_class


def _call_and_score(centinela, item, vuln, tier, data_class, prompt_hash, cooling):
    """One provider call recorded as purpose 'evaluation', scored against the analyst's label."""
    from core import ai_schemas
    from core.ai_call_context import ai_call_context
    label, fn, deadline = tier
    usage, t0 = {}, time.time()
    row = {"vuln_id": item["vuln_id"], "label": item["label"], "rule": item["rule"], "tier": label, "data_class": data_class,
           "scanner_severity": vuln.get("severity")}
    with ai_call_context("evaluation", vuln["id"], prompt_version=centinela.CORRELATION_PROMPT_VERSION, prompt_hash=prompt_hash):
        try:
            content = centinela._call_with_hard_deadline(lambda: fn(usage), deadline, label)
            centinela._record_ai_usage(label, bool(content), usage, t0,
                                       error_text=None if content else "respuesta vacía", error_kind=None if content else "empty")
        except Exception as exc:
            secs = centinela._cooldown_seconds(exc)
            centinela._record_ai_usage(label, False, usage, t0, error_text=str(exc), cooldown_secs=secs)
            # A cloud quota or 503 is transient: skip the tier only until then. A local model (ollama:*) has no quota: a pause would
            # just skip the rest of the run in seconds (pilot 2026-12-11: one timeout, then 39 findings skipped), so it never pauses.
            if secs and not label.startswith("ollama:"):
                cooling[label] = time.time() + secs
            row.update(outcome="call_failed", error=str(exc)[:200], latency_ms=int((time.time() - t0) * 1000))
            return row
    row["latency_ms"] = int((time.time() - t0) * 1000)
    row["tokens"] = (usage.get("prompt") or 0) + (usage.get("completion") or 0)
    parsed, err = ai_schemas.parse_and_validate_verdict(content or "")
    if parsed is None:
        row.update(outcome="schema_invalid", error=(err or "")[:200])
    else:
        row["model_severity"] = parsed.get("severidad_real")
        row["outcome"] = judge(item["label"], vuln.get("severity"), parsed.get("severidad_real"))
    return row


class _Budget:
    """Which tier may still be called: tier filter, cooldowns, total and per-tier caps (skips are counted, never silent)."""

    def __init__(self, a, cooling):
        self.only = {t.strip() for t in (a.tiers or "").split(",") if t.strip()}
        self.cooling, self.a = cooling, a
        self.calls, self.per_tier, self.skipped = 0, defaultdict(int), defaultdict(int)
        minutes = getattr(a, "time_budget_min", None)
        self.stop_at = time.time() + minutes * 60 if minutes else None

    def allow(self, label):
        if self.only and label not in self.only:
            return False
        reason = None
        if self.stop_at is not None and time.time() >= self.stop_at:
            reason = "time_budget"
        elif self.cooling.get(label, 0) > time.time():
            reason = f"cooldown:{label}"
        elif self.a.dry_run:
            return False
        elif self.calls >= self.a.max_calls:
            reason = "max_calls"
        elif self.per_tier[label] >= self.a.max_per_tier:
            reason = f"max_per_tier:{label}"
        if reason:
            self.skipped[reason] += 1
            return False
        self.calls += 1
        self.per_tier[label] += 1
        return True


def _previous_results(set_path, prompt_version):
    """Scored answers of earlier runs over the same frozen set and prompt version (failed calls are not 'done': they are retried)."""
    import glob
    out = []
    for path in sorted(glob.glob(os.path.join(EVAL_DIR, "ai_eval_run_*.json"))):
        try:
            with open(path, encoding="utf-8") as fh:
                run = json.load(fh)
        except (OSError, ValueError):
            print(f"⚠️ no se pudo leer {path}; se ignora")
            continue
        if os.path.basename(run.get("set", "")) != os.path.basename(set_path) or run.get("prompt_version") != prompt_version:
            continue
        out.extend(r for r in run.get("results", []) if r.get("outcome") != "call_failed")
    return out


def cmd_run(a):
    import centinela

    with open(a.set, encoding="utf-8") as fh:
        eval_set = json.load(fh)
    items = interleave(eval_set["items"])
    findings = _load_findings([i["vuln_id"] for i in items])
    cooling = {} if a.ignore_cooldown else _tiers_in_cooldown()
    ollama = ({"url": a.ollama_url, "model": a.ollama_model, "deadline": a.ollama_deadline} if a.ollama_url and a.ollama_model else None)
    budget = _Budget(a, cooling)
    results = []
    done = set()
    if a.skip_done:
        done = {(r["vuln_id"], r["tier"]) for r in _previous_results(a.set, centinela.CORRELATION_PROMPT_VERSION)}
        print(f"Respuestas ya puntuadas en corridas anteriores (se omiten): {len(done)}")
    path = None
    if not a.dry_run:
        os.makedirs(EVAL_DIR, exist_ok=True)
        path = os.path.join(EVAL_DIR, f"ai_eval_run_{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json")

    def save():
        # written after every answer: a run stopped from outside (time limit, restart) keeps what it scored
        if not path:
            return
        out = {"run_at": dt.datetime.now(dt.timezone.utc).isoformat(), "set": a.set, "prompt_version": centinela.CORRELATION_PROMPT_VERSION,
               "with_rag": a.with_rag, "calls": budget.calls, "skipped": dict(budget.skipped),
               "summary": summarize(results), "results": results}
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(out, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, path)

    for n, item in enumerate(items, 1):
        if budget.stop_at is not None and time.time() >= budget.stop_at:
            print("Presupuesto de tiempo agotado: se detiene la corrida.")
            break
        vuln = findings.get(item["vuln_id"])
        if not vuln:
            budget.skipped["finding_gone"] += 1
            continue
        prompt, prompt_hash, tiers, excluded, data_class = _build_prompt(centinela, vuln, a.with_rag, ollama)
        print(f"[{n}/{len(items)}] {item['label']:<15} {vuln['cve_id'][:50]:<50} clase={data_class} prompt={len(prompt)}c "
              f"excluidos por política={excluded or '-'}", flush=True)
        for tier in tiers:
            if (item["vuln_id"], tier[0]) in done:
                continue
            if budget.allow(tier[0]):
                results.append(_call_and_score(centinela, item, vuln, tier, data_class, prompt_hash, cooling))
                save()

    save()
    if path:
        print(f"\nResultado completo: {path}")
    print_summary(summarize(results), budget.skipped)


def summarize(results):
    per = defaultdict(lambda: defaultdict(int))
    lat = defaultdict(list)
    for r in results:
        p = per[r["tier"]]
        p["calls"] += 1
        p[r["outcome"]] += 1
        if r["outcome"] not in ("call_failed",):
            p["answered"] += 1
            lat[r["tier"]].append(r.get("latency_ms") or 0)
            p["tokens"] += r.get("tokens") or 0
        if r["label"] == "Vulnerabilidad" and r["outcome"] not in ("call_failed", "schema_invalid", "unreadable"):
            p["n_vuln"] += 1
        if r["label"] == "Falso positivo" and r["outcome"] not in ("call_failed", "schema_invalid", "unreadable"):
            p["n_fp"] += 1
    out = {}
    for tier, p in per.items():
        ls = sorted(lat[tier])
        scored = p["n_vuln"] + p["n_fp"]
        out[tier] = {
            **{k: int(v) for k, v in p.items()},
            "json_valid_pct": round(100 * (p["answered"] - p["schema_invalid"]) / p["answered"], 1) if p["answered"] else None,
            # the costly error: the analyst says it is a vulnerability and the model says there is no risk
            "false_dismissal_pct": round(100 * p["false_dismissal"] / p["n_vuln"], 1) if p["n_vuln"] else None,
            "fp_recognised_pct": round(100 * (p["fp_dismissed"] + p["fp_lowered"]) / p["n_fp"], 1) if p["n_fp"] else None,
            "median_latency_s": round(statistics.median(ls) / 1000, 1) if ls else None,
            "p95_latency_s": round(ls[min(len(ls) - 1, int(0.95 * len(ls)))] / 1000, 1) if ls else None,
            "small_sample": scored < SMALL_SAMPLE,
        }
    return out


def cmd_summary(a):
    """Combined score of every run over the same frozen set and prompt version (one answer per finding and provider: the latest)."""
    import centinela
    pv = a.prompt_version or centinela.CORRELATION_PROMPT_VERSION
    latest = {}
    for r in _previous_results(a.set, pv):
        latest[(r["vuln_id"], r["tier"])] = r
    print(f"Conjunto {a.set} · prompt {pv} · {len(latest)} respuestas puntuadas")
    print_summary(summarize(list(latest.values())), {})


def print_summary(summary, skipped):
    if not summary:
        print("\nSin respuestas que puntuar." + (f" Omitidos: {dict(skipped)}" if skipped else ""))
        return
    print("\nProveedor".ljust(34) + "Resp  JSON%  FalsoDesc%  FP-recon%  Med(s)  p95(s)  Fallas")
    for tier, s in sorted(summary.items()):
        fmt = lambda v: "—" if v is None else str(v)  # noqa: E731
        print(f"{tier[:33]:<33} {s.get('answered', 0):>4}  {fmt(s['json_valid_pct']):>5}  {fmt(s['false_dismissal_pct']):>10}  "
              f"{fmt(s['fp_recognised_pct']):>9}  {fmt(s['median_latency_s']):>6}  {fmt(s['p95_latency_s']):>6}  {s.get('call_failed', 0):>6}"
              + ("   (muestra pequeña)" if s["small_sample"] else ""))
    if skipped:
        print(f"Omitidos: {dict(skipped)}")
    print("Límite: la etiqueta del analista es de causa raíz (regla); un desacuerdo es una pista, no una prueba.")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("freeze")
    f.add_argument("--per-class", type=int, default=20)
    f.add_argument("--seed", type=int, default=20261210)
    f.add_argument("--rules-created-by-prefix", default="seed:proyecto-a_Hallazgos")
    f.add_argument("--out")
    r = sub.add_parser("run")
    r.add_argument("--set", required=True)
    r.add_argument("--tiers", help="comma-separated tier labels (default: every tier the data policy allows)")
    r.add_argument("--max-calls", type=int, default=120)
    r.add_argument("--max-per-tier", type=int, default=16,
                   help="calls per provider (default 16): free daily quotas are shared with production")
    r.add_argument("--with-rag", action="store_true", help="include RAG precedents (may leak labels of the same rule)")
    r.add_argument("--ignore-cooldown", action="store_true")
    r.add_argument("--dry-run", action="store_true")
    r.add_argument("--skip-done", action="store_true",
                   help="omit finding/provider pairs already scored by earlier runs of this set and prompt version (nightly runs add up)")
    r.add_argument("--time-budget-min", type=int, help="no new call after this many minutes (the call in flight finishes)")
    r.add_argument("--ollama-url", help="local Ollama server: adds 'ollama:<model>' as an evaluation-only tier")
    r.add_argument("--ollama-model")
    r.add_argument("--ollama-deadline", type=int, default=1800, help="seconds per local answer (CPU-only inference is slow)")
    sm = sub.add_parser("summary")
    sm.add_argument("--set", required=True)
    sm.add_argument("--prompt-version")
    a = ap.parse_args()
    {"freeze": cmd_freeze, "run": cmd_run, "summary": cmd_summary}[a.cmd](a)


if __name__ == "__main__":
    main()
