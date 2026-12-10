"""
Centinela Native OWASP LLM & AI Governance Auditor
Audits AI prompts, context windows, and RAG pipelines against OWASP Top 10 for LLMs.
"""
import os
import re
from typing import List, Dict, Any
from core import db_manager


def audit_llm_prompts_and_context(file_path: str, content: str) -> List[Dict[str, Any]]:
    """Audits code for OWASP LLM security risks (Python, JS/TS, React/Angular, HTML)."""
    findings: List[Dict[str, Any]] = []
    lines = content.splitlines()
    low_path = (file_path or "").lower()
    is_frontend = low_path.endswith((".ts", ".tsx", ".js", ".jsx", ".html"))

    # 1. LLM01: Prompt Injection Risks (Unsanitised User Input interpolated directly in Prompt)
    prompt_inj_patterns = [
        (r'prompt\s*=\s*f["\'].*?\{.*?user.*?\}"', "OWASP-LLM01-PROMPT-INJECTION", "HIGH", "Potential Prompt Injection: User input directly interpolated into LLM prompt string without sanitization or Guardrails."),
        (r'contents\s*=\s*f["\'].*?\{', "OWASP-LLM01-PROMPT-INJECTION", "MEDIUM", "Dynamic prompt content string construction without boundary validation."),
    ]
    js_prompt_inj_patterns = [
        (
            r'(?:prompt|systemPrompt|userPrompt|messages)\s*[:=]\s*`[^`]*\$\{[^}]*(?:req\.(?:body|query|params)|userInput|prompt|message|input)[^}]*\}[^`]*`',
            "OWASP-LLM01-PROMPT-INJECTION-JS",
            "HIGH",
            "OWASP LLM01 (JS/TS): Entrada de usuario interpolada directamente en plantilla de prompt/mensajes sin delimitación ni validación.",
        ),
        (
            r'role\s*:\s*["\']user["\']\s*,\s*content\s*:\s*`[^`]*\$\{[^}]+\}[^`]*`',
            "OWASP-LLM01-PROMPT-INJECTION-JS",
            "MEDIUM",
            "OWASP LLM01 (JS/TS): Construcción de mensaje de usuario por template literal sin separación de instrucciones.",
        ),
    ]

    # 2. LLM02: Sensitive Information Disclosure (PII / Keys in Prompts & Frontend Keys)
    info_leak_patterns = [
        (r'(password|jwt|api_key|secret_key|credit_card)\s*[:=]\s*.*?(prompt|contents|messages)', "OWASP-LLM02-PII-PROMPT-LEAK", "HIGH", "Potential Data Leak: Sensitive credential or PII included in LLM prompt payload."),
    ]
    frontend_key_patterns = [
        (r'dangerouslyAllowBrowser\s*:\s*true', "OWASP-LLM02-FRONTEND-API-KEY", "CRITICAL", "OWASP LLM02: Cliente LLM configurado con `dangerouslyAllowBrowser: true` exponiendo credenciales en el navegador."),
        (r'(?:openai|anthropic|groq|generativelanguage\.googleapis\.com).*?(?:Bearer\s+[A-Za-z0-9_.-]{12,}|api[-_]?key\s*[:=]\s*["\'][^"\']{12,}["\'])', "OWASP-LLM02-FRONTEND-API-KEY", "CRITICAL", "OWASP LLM02: Credencial o llamada autenticada a proveedor LLM incrustada directamente en código frontend."),
        (r'\b(?:sk-[A-Za-z0-9_-]{20,}|gsk_[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,})\b', "OWASP-LLM02-FRONTEND-API-KEY", "CRITICAL", "OWASP LLM02: Llave de API de proveedor IA expuesta en archivo frontend."),
    ]

    # 3. LLM05: Improper Output Handling (Model output passed to eval/HTML/DOM/SQL sinks)
    improper_output_patterns = [
        (r'\b(?:eval|Function)\s*\([^)]*(?:response|completion|llm_?output|ai_?text|model_?reply)\b', "OWASP-LLM05-IMPROPER-OUTPUT-HANDLING", "CRITICAL", "OWASP LLM05: Salida de modelo LLM pasada a `eval()`/`Function()` sin validación ni sandbox."),
        (r'(?:innerHTML|dangerouslySetInnerHTML|bypassSecurityTrust(?:Html|ResourceUrl|Script)|\.html\s*\()\s*(?:=|:|\()?\s*[^;\n]*(?:response|completion|llm_?output|ai_?text|model_?reply)', "OWASP-LLM05-IMPROPER-OUTPUT-HANDLING", "HIGH", "OWASP LLM05: Salida de LLM inyectada en sink HTML/DOM sin sanitización (riesgo de XSS)."),
        (r'cursor\.execute\s*\(\s*f["\'][^"\']*\{[^}]*(?:response|completion|llm_?output|ai_?text)[^}]*\}', "OWASP-LLM05-IMPROPER-OUTPUT-HANDLING", "CRITICAL", "OWASP LLM05: Salida de LLM interpolada en consulta SQL sin parámetros (riesgo de SQLi)."),
    ]

    # 4. LLM06: Excessive Agency / Unchecked Code or OS Command Execution
    excessive_agency_patterns = [
        (r'exec\s*\(\s*response', "OWASP-LLM06-EXCESSIVE-AGENCY", "CRITICAL", "OWASP LLM06 Excessive Agency: Dynamic execution of AI-generated string via eval()/exec() without human-in-the-loop or sandbox validation."),
        (r'\b(?:os\.system|subprocess\.(?:run|Popen|call|check_output))\s*\([^)]*(?:response|completion|llm_?output|ai_?cmd|model_?cmd)', "OWASP-LLM06-EXCESSIVE-AGENCY", "CRITICAL", "OWASP LLM06 Excessive Agency: Ejecución directa de comandos del sistema operativo derivados de salida de IA sin confirmación ni lista blanca."),
    ]

    line_patterns = prompt_inj_patterns + info_leak_patterns + improper_output_patterns + excessive_agency_patterns
    if is_frontend:
        line_patterns = line_patterns + js_prompt_inj_patterns + frontend_key_patterns

    seen = set()
    for idx, line in enumerate(lines, 1):
        for pattern, rule_id, severity, desc in line_patterns:
            if re.search(pattern, line, re.IGNORECASE):
                key = (idx, rule_id)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "cve_id": rule_id,
                    "severity": severity,
                    "file": file_path,
                    "line": idx,
                    "description": f"{desc} Line {idx}: {line.strip()[:200]}",
                })

    # 5. LLM10: Unbounded Consumption (LLM calls/clients lacking BOTH max_tokens and timeout in call window)
    llm_call_re = re.compile(
        r'(?:chat\.completions\.create|/v1/chat/completions|models\.generate_content|ChatOpenAI|ChatOllama)\s*\(',
        re.IGNORECASE,
    )
    limits_re = re.compile(
        r'(?:max_tokens|max_output_tokens|maxCompletionTokens|num_predict|timeout|request_timeout|HttpOptions|AbortSignal\.timeout)',
        re.IGNORECASE,
    )
    for m in llm_call_re.finditer(content):
        line_no = content.count("\n", 0, m.start()) + 1
        window = "\n".join(lines[max(0, line_no - 1):min(len(lines), line_no + 12)])
        if not limits_re.search(window):
            key = (line_no, "OWASP-LLM10-UNBOUNDED-CONSUMPTION")
            if key not in seen:
                seen.add(key)
                findings.append({
                    "cve_id": "OWASP-LLM10-UNBOUNDED-CONSUMPTION",
                    "severity": "MEDIUM",
                    "file": file_path,
                    "line": line_no,
                    "description": (
                        f"OWASP LLM10 Unbounded Consumption: Llamada o cliente LLM sin límite explícito de "
                        f"`max_tokens`/`max_output_tokens` ni `timeout` en ventana cercana. Line {line_no}"
                    ),
                })

    return findings


def run_llm_governance_audit(target_dir: str = "/app", asset_id: str = None) -> List[Dict[str, Any]]:
    """Scans target directory for LLM & AI safety risks.

    Persistence fixed 2026-08-27: previously did a raw
    `INSERT ... (cve_id, severity, description, status, detected_at) ON CONFLICT DO NOTHING`
    with NO asset_id / url_path / scan_engine / fingerprint. Per CLAUDE.md gotcha #3 the
    `ON CONFLICT DO NOTHING` matched no constraint, so every run re-inserted every finding --
    confirmed live: 22 identical OWASP-LLM02-PII-PROMPT-LEAK rows, all NULL asset_id, all OPEN.
    Now routes through the shared log_finding_deduplicated() like every other native engine,
    with a real file:line url_path, and reconciles findings that stopped being detected.
    """
    all_findings = []

    for root, _, files in os.walk(target_dir):
        if any(ignored in root for ignored in [".git", "node_modules", "__pycache__", ".venv", "data/remediation", "data/sonar_scans", "everything-claude-code", ".agents", ".mvn", "/target/", "\\target\\"]):
            continue
        for file in files:
            if file.endswith((".py", ".js", ".ts", ".jsx", ".tsx", ".html")):
                full_path = os.path.join(root, file)
                try:
                    with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    all_findings.extend(audit_llm_prompts_and_context(full_path, content))
                except Exception as e:
                    print(f"⚠️ [LLM-Auditor] Error reading {full_path}: {e}")

    try:
        from core import deduplication_engine
        active_fingerprints = set()
        with db_manager.get_db_cursor() as cur:
            # Guard against dangling rows: only persist against an asset that actually exists.
            # auditor_ext.py dispatches AI-LLM-Endpoint assets here with ids that may be
            # synthetic/transient (99xxx range) and no matching infra_inventory row -- and this
            # auditor only ever scans local source (target_dir), never a remote endpoint, so
            # there is nothing meaningful to attribute to such an asset anyway.
            if asset_id is not None:
                cur.execute("SELECT 1 FROM public.infra_inventory WHERE id = %s", (asset_id,))
                if cur.fetchone() is None:
                    print(f"⚠️ [LLM-Auditor] asset_id {asset_id} not in infra_inventory -- "
                          f"returning {len(all_findings)} finding(s) without persisting.")
                    return all_findings
            for item in all_findings:
                rel_path = os.path.relpath(item["file"], target_dir) if item.get("file") else "unknown"
                location = f"{rel_path}:{item.get('line', 0)}"
                description = f"**Archivo:** `{rel_path}` (Línea {item.get('line', 0)})\n{item['description']}"
                active_fingerprints.add(
                    deduplication_engine.calculate_fingerprint(asset_id, item["cve_id"], location))
                deduplication_engine.log_finding_deduplicated(
                    cur, asset_id, item["cve_id"], item["severity"], description,
                    "llm-governance", url_path=location, open_status="OPEN", preserve_status=True
                )
            if asset_id is not None:
                resolved = deduplication_engine.reconcile_resolved_findings(
                    cur, asset_id, "llm-governance", active_fingerprints)
                if resolved:
                    print(f"✅ [LLM-Auditor] Reconciled {resolved} stale llm-governance finding(s) for asset {asset_id}.")
    except Exception as db_err:
        print(f"⚠️ [LLM-Auditor] Could not log findings to DB: {db_err}")

    return all_findings


def run(asset_id: str = None, endpoint: str = "") -> List[Dict[str, Any]]:
    """Wrapper function for auditor_ext compatibility."""
    print(f"🤖 [Auditor-LLM-Governance] Auditing AI/LLM endpoint or codebase: {endpoint}")
    return run_llm_governance_audit(asset_id=asset_id)
