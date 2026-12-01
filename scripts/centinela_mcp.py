#!/usr/bin/env python3
"""Servidor MCP de SOLO LECTURA sobre la API de Centinela (ADR-0026).

Un agente (Claude Code, Cursor…) puede preguntar por hallazgos, cobertura y estado sin tocar nada. Diseño tomado del servidor MCP de
auto-ontology, escrito aquí desde cero:
  * lista permitida de herramientas (6), no un volcado de las ~150 rutas: todas son GET y ninguna aprueba, suprime ni escribe;
  * las descripciones están escritas para quien decide qué herramienta usar, no como documentación de la API;
  * no guarda credenciales ni permisos propios: llama a la API con el token PERSONAL de quien lo ejecuta (cnt_…, ver /api/api-tokens), así
    que ve exactamente lo que ese rol y ese alcance de datos permiten; el token no se recibe como argumento de ninguna herramienta;
  * `check_readiness` separa `blockers` (lo que impide trabajar) de `unverified` (lo que este token no tiene permiso de ver).

Configuración (entorno): CENTINELA_API_URL (por omisión https://centinela.example.internal), CENTINELA_API_TOKEN (obligatorio),
CENTINELA_CA_BUNDLE (CA interna) o CENTINELA_TLS_VERIFY=0 (solo si no hay CA).
Cliente MCP:  {"mcpServers": {"centinela": {"command": "python3", "args": ["scripts/centinela_mcp.py"], "env": {"CENTINELA_API_TOKEN": "cnt_…"}}}}
Solo biblioteca estándar. Protocolo MCP por stdio (JSON-RPC 2.0).
"""
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Optional

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "centinela", "version": "1.0.0"}
MAX_TEXT = 20000
SEV_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "INFORMATIONAL": 1}

Fetch = Callable[[str, Optional[Dict[str, Any]]], Any]      # (path, query) -> JSON; raises ApiError


class ApiError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(f"HTTP {status}: {detail}")
        self.status = status


def http_fetch(path: str, query: Optional[Dict[str, Any]] = None) -> Any:
    base = os.environ.get("CENTINELA_API_URL", "https://centinela.example.internal").rstrip("/")
    token = os.environ.get("CENTINELA_API_TOKEN", "")
    if not token:
        raise ApiError(0, "falta CENTINELA_API_TOKEN: crea un token personal en /api/api-tokens")
    url = base + path + (("?" + urllib.parse.urlencode({k: v for k, v in (query or {}).items() if v is not None})) if query else "")
    ctx = None
    if url.startswith("https"):
        ctx = ssl.create_default_context(cafile=os.environ.get("CENTINELA_CA_BUNDLE") or None)
        if os.environ.get("CENTINELA_TLS_VERIFY", "1") == "0":
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60, context=ctx) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise ApiError(e.code, e.read().decode("utf-8", "replace")[:300]) from e
    except urllib.error.URLError as e:
        raise ApiError(0, f"Centinela no responde: {e.reason}") from e


def tool_check_readiness(fetch: Fetch, args: Dict[str, Any]) -> Dict[str, Any]:
    blockers, unverified = [], []
    ready: Dict[str, Any] = {}
    try:
        ready = fetch("/api/health/ready", None)
    except ApiError as e:
        blockers.append(f"Centinela no está lista ({e}). Espera o avisa a quien lo administra.")
    engines = None
    try:
        engines = fetch("/api/engines/status", None)
    except ApiError as e:
        if e.status in (401, 403):
            unverified.append("estado de los motores (tu token no lo permite o expiró: revisa /api/api-tokens)")
        else:
            blockers.append(f"no se pudo leer el estado de los motores ({e})")
    if engines is not None and any(x.get("status") not in ("OPERATIONAL", "operational", "Online") for x in (engines.get("engines") or [])[:200] if isinstance(x, dict) and x.get("status")):
        unverified.append("algún motor no figura operativo: consulta get_coverage antes de afirmar que un activo está limpio")
    return {"ready": not blockers and bool(ready.get("status") == "ready"), "schema": ready.get("schema"), "blockers": blockers, "unverified": unverified}


def tool_list_assets(fetch: Fetch, args: Dict[str, Any]) -> Dict[str, Any]:
    prefix = (args.get("prefix") or "").lower()
    limit = max(1, min(int(args.get("limit") or 50), 200))
    rows = [a for a in fetch("/api/inventory", None) if prefix in str(a.get("asset_name", "")).lower()]
    keep = ("asset_name", "asset_type", "status", "last_audit", "criticality")
    return {"total": len(rows), "shown": min(limit, len(rows)), "assets": [{k: a.get(k) for k in keep} for a in rows[:limit]]}


def tool_get_findings(fetch: Fetch, args: Dict[str, Any]) -> Dict[str, Any]:
    asset = args.get("asset_name")
    if not asset:
        raise ValueError("asset_name es obligatorio (usa list_assets para encontrarlo)")
    floor = SEV_ORDER.get(str(args.get("min_severity") or "LOW").upper(), 2)
    rule = (args.get("rule") or "").lower()
    limit = max(1, min(int(args.get("limit") or 30), 100))
    run = fetch("/api/reports/sarif", {"asset_name": asset})["runs"][0]
    items = []
    for r in run["results"]:
        sev = str(r["properties"].get("effectiveSeverity") or "INFO").upper()
        if SEV_ORDER.get(sev, 1) < floor or (rule and rule not in r["ruleId"].lower()) or r.get("suppressions"):
            continue
        loc = r["locations"][0]["physicalLocation"]
        line = (loc.get("region") or {}).get("startLine")
        items.append({"rule": r["ruleId"], "severity": sev, "raw_severity": r["properties"].get("severity"), "verdict": r["properties"].get("riskVerdict"),
                      "where": loc["artifactLocation"]["uri"] + (f":{line}" if line else ""), "summary": r["message"]["text"][:240]})
    items.sort(key=lambda x: -SEV_ORDER.get(x["severity"], 1))
    return {"asset": asset, "matching": len(items), "shown": min(limit, len(items)), "truncated_by_server": run["properties"].get("truncated", False),
            "findings": items[:limit], "note": "Abiertos y no suprimidos; severidad efectiva (la IA puede haberla bajado: ver verdict)."}


def tool_get_scan_comparison(fetch: Fetch, args: Dict[str, Any]) -> Dict[str, Any]:
    asset = args.get("asset_name")
    if not asset:
        raise ValueError("asset_name es obligatorio")
    return fetch("/api/reports/comparison/asset/" + urllib.parse.quote(asset, safe="/"), {"format": "json"})


def tool_get_coverage(fetch: Fetch, args: Dict[str, Any]) -> Dict[str, Any]:
    cov = fetch("/api/coverage", None)
    engines = fetch("/api/engines/status", None)
    return {"coverage_by_framework": {k: cov[k] for k in cov if k in ("top10", "api10", "llm10", "asvs", "wstg", "wcag", "iso", "cmmi")},
            "engines": engines.get("summary", engines),
            "note": "«Cubierto» significa que existe un detector, no que el activo cumpla. Sin hallazgos NO es lo mismo que limpio si el motor no corrió."}


def tool_get_vex(fetch: Fetch, args: Dict[str, Any]) -> Dict[str, Any]:
    asset = args.get("asset_name")
    if not asset:
        raise ValueError("asset_name es obligatorio")
    doc = fetch("/api/reports/vex", {"asset_name": asset, "reviewed_only": "true" if args.get("reviewed_only") else None})
    counts: Dict[str, int] = {}
    for s in doc["statements"]:
        counts[s["status"]] = counts.get(s["status"], 0) + 1
    return {"asset": asset, "counts": counts, "statements": doc["statements"][:int(args.get("limit") or 40)]}


TOOL_SPECS = [
    {"name": "check_readiness", "handler": tool_check_readiness, "inputSchema": {"type": "object", "properties": {}},
     "description": "Empieza aquí. Dice si Centinela puede responder ahora (base de datos y esquema al día) y qué no pudo verificarse con tu token. "
                    "Si `ready` es falso, no sigas: lo que devuelvan las otras herramientas no sería fiable."},
    {"name": "list_assets", "handler": tool_list_assets,
     "inputSchema": {"type": "object", "properties": {"prefix": {"type": "string", "description": "Parte del nombre, p. ej. GitLab/grupo/proyecto"}, "limit": {"type": "integer"}}},
     "description": "Busca activos por nombre (repositorios con su rama @rama, servidores, URL). Úsala para obtener el nombre exacto que piden las demás herramientas."},
    {"name": "get_findings", "handler": tool_get_findings,
     "inputSchema": {"type": "object", "required": ["asset_name"], "properties": {"asset_name": {"type": "string"}, "min_severity": {"type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]},
                                                                                  "rule": {"type": "string", "description": "Filtra por parte del id de regla"}, "limit": {"type": "integer"}}},
     "description": "Hallazgos abiertos de un activo, más graves primero, con la severidad efectiva (la que cuenta) y si la IA la bajó. No incluye suprimidos ni resueltos."},
    {"name": "get_scan_comparison", "handler": tool_get_scan_comparison,
     "inputSchema": {"type": "object", "required": ["asset_name"], "properties": {"asset_name": {"type": "string"}}},
     "description": "Qué se solventó, qué persiste y qué es nuevo entre el último escaneo del activo y el anterior. Úsala para verificar que una corrección funcionó."},
    {"name": "get_coverage", "handler": tool_get_coverage, "inputSchema": {"type": "object", "properties": {}},
     "description": "Qué marcos (OWASP, ASVS, WSTG, WCAG, ISO, CMMI) cubre Centinela y qué motores produjeron datos. Úsala antes de afirmar que algo «no tiene hallazgos»."},
    {"name": "get_vex", "handler": tool_get_vex,
     "inputSchema": {"type": "object", "required": ["asset_name"], "properties": {"asset_name": {"type": "string"}, "reviewed_only": {"type": "boolean"}, "limit": {"type": "integer"}}},
     "description": "Estado de cada CVE de las dependencias del activo: afectado (con la versión a la que actualizar) o no afectado (aprobado por una persona o sin import del paquete)."},
]
_HANDLERS = {t["name"]: t["handler"] for t in TOOL_SPECS}


def bound(text: str) -> str:
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + f"\n… [recortado a {MAX_TEXT} caracteres; pide menos filas o filtra]"


def handle_request(req: Dict[str, Any], fetch: Fetch = http_fetch) -> Optional[Dict[str, Any]]:
    method, req_id, params = req.get("method"), req.get("id"), req.get("params") or {}
    if method == "notifications/initialized" or (req_id is None and method != "initialize"):
        return None
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [{k: t[k] for k in ("name", "description", "inputSchema")} for t in TOOL_SPECS]}}
    if method == "tools/call":
        handler = _HANDLERS.get(params.get("name"))
        if not handler:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Herramienta desconocida: {params.get('name')}"}}
        try:
            text = bound(json.dumps(handler(fetch, params.get("arguments") or {}), ensure_ascii=False, indent=1))
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": text}], "isError": False}}
        except (ApiError, ValueError) as e:
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": f"Error: {e}"}], "isError": True}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Método no soportado: {method}"}}


def serve_stdio() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            resp = handle_request(json.loads(line))
        except json.JSONDecodeError as e:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(e)}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(serve_stdio())
