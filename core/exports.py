"""Formatos estándar de intercambio de hallazgos: SARIF 2.1.0 y OpenVEX 0.2 (ADR-0026).

La idea viene del papel de Ossie en auto-ontology: que lo que Centinela sabe no quede encerrado en su base. SARIF lo leen GitLab, VS Code y
la skill de consolidación de resident-agent-os; OpenVEX permite declarar, junto al SBOM CycloneDX que ya exportamos, qué CVE de una
dependencia afecta o no afecta a un activo.

Funciones puras (reciben filas ya leídas): la consulta y el control de alcance viven en api/routers/reports.py.
Honestidad de los datos: `not_affected` solo sale de (a) una supresión aprobada por una persona o (b) la señal de alcanzabilidad basada en
importaciones de Centinela, y en el segundo caso la declaración lo dice (`impact_statement`); con `reviewed_only` solo (a).
"""
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note", "INFORMATIONAL": "note"}
SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "0.0"}     # GitLab/GitHub read this property
MAX_RESULTS = 5000

_PATH_LINE = re.compile(r"^(?P<path>[^:\s][^:]*?):(?P<line>\d+)$")
_ECOSYSTEM = {"package.json": "npm", "package-lock.json": "npm", "pom.xml": "maven", "requirements.txt": "pypi", "go.mod": "golang",
              "composer.json": "composer", "build.gradle": "maven"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _severity(row: Dict[str, Any]) -> str:
    return str(row.get("real_severity") or row.get("severity") or "INFO").upper()


def sarif_for_asset(asset_name: str, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """SARIF con un resultado por hallazgo. `rows`: cve_id, severity, real_severity, risk_verdict, description, url_path, fingerprint_hash,
    finding_category, status, suppression_reason (puede faltar). Los suprimidos salen con `suppressions` (SARIF) en lugar de omitirse."""
    rules: Dict[str, Dict[str, Any]] = {}
    results = []
    for row in rows[:MAX_RESULTS]:
        rule_id = str(row["cve_id"])
        sev = _severity(row)
        rule = rules.setdefault(rule_id, {"id": rule_id, "name": rule_id, "shortDescription": {"text": rule_id},
                                          "properties": {"security-severity": SECURITY_SEVERITY.get(sev, "0.0"),
                                                         "tags": [row.get("finding_category") or "VULNERABILITY"]}})
        rule["properties"]["security-severity"] = max(rule["properties"]["security-severity"], SECURITY_SEVERITY.get(sev, "0.0"), key=float)
        loc = str(row.get("url_path") or "")
        m = _PATH_LINE.match(loc)
        if m:
            location = {"physicalLocation": {"artifactLocation": {"uri": m.group("path")}, "region": {"startLine": int(m.group("line"))}}}
        else:
            location = {"physicalLocation": {"artifactLocation": {"uri": loc or asset_name}}}
        result: Dict[str, Any] = {
            "ruleId": rule_id, "level": LEVEL.get(sev, "warning"), "message": {"text": str(row.get("description") or rule_id)[:4000]},
            "locations": [location],
            "properties": {"severity": row.get("severity"), "effectiveSeverity": sev, "riskVerdict": row.get("risk_verdict"),
                           "category": row.get("finding_category"), "status": row.get("status")}}
        if row.get("fingerprint_hash"):
            result["partialFingerprints"] = {"centinelaFingerprint/v1": row["fingerprint_hash"]}
        if row.get("status") == "SUPPRESSED":
            result["suppressions"] = [{"kind": "external", "status": "accepted", "justification": str(row.get("suppression_reason") or "supresión registrada en Centinela")[:500]}]
        results.append(result)
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Centinela AI", "informationUri": "https://github.com/maintainer/centinela-ai", "rules": list(rules.values())}},
        "automationDetails": {"id": f"centinela/{asset_name}"},
        "results": results,
        "properties": {"asset": asset_name, "generatedAt": _now(), "totalFindings": len(rows), "truncated": len(rows) > MAX_RESULTS}}]}


def _field(description: str, label: str) -> Optional[str]:
    m = re.search(r"\*\*" + re.escape(label) + r":\*\*\s*`?([^\n`]+)`?", description or "")
    return m.group(1).strip() if m else None


def purl_of(description: str) -> Optional[str]:
    """purl del componente de un hallazgo SCA (paquete, versión instalada y ecosistema por el manifiesto), None si faltan datos."""
    package, version, manifest = _field(description, "Paquete"), _field(description, "Versión instalada"), _field(description, "Manifiesto")
    eco = _ECOSYSTEM.get((manifest or "").split("/")[-1])
    if not (package and version and eco):
        return None
    if eco == "maven" and ":" in package:
        group, artifact = package.split(":", 1)
        return f"pkg:maven/{quote(group)}/{quote(artifact)}@{quote(version)}"
    if eco == "npm" and package.startswith("@") and "/" in package:
        scope, name = package.split("/", 1)
        return f"pkg:npm/%40{quote(scope[1:])}/{quote(name)}@{quote(version)}"
    return f"pkg:{eco}/{quote(package, safe='/')}@{quote(version)}"


def openvex_for_asset(asset_name: str, rows: List[Dict[str, Any]], reviewed_only: bool = False) -> Dict[str, Any]:
    """OpenVEX con una declaración por (CVE, componente) de los hallazgos SCA del activo. `rows` añade `human_approved` (bool): la supresión
    que lo cubre fue aprobada por una persona."""
    statements: Dict[tuple, Dict[str, Any]] = {}
    for row in rows:
        cve = re.sub(r"^SCA-", "", str(row.get("cve_id") or ""))
        purl = purl_of(str(row.get("description") or ""))
        if not cve or not purl or row.get("status") == "RESOLVED":
            continue
        unreachable = (_field(str(row.get("description") or ""), "Alcanzabilidad") or "").upper() == "UNREACHABLE"
        if row.get("status") == "SUPPRESSED" and row.get("human_approved"):
            stmt = {"status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
                    "impact_statement": f"Aceptado por una persona en Centinela: {str(row.get('suppression_reason') or 'sin justificación')[:300]}"}
        elif unreachable and not reviewed_only:
            stmt = {"status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
                    "impact_statement": "Centinela no encontró ningún import/require del paquete en el código (señal basada en importaciones, no en grafo de "
                                        "llamadas: sin revisión humana)."}
        elif row.get("status") == "SUPPRESSED":
            continue                                           # suppressed without human approval: no claim in either direction
        else:
            stmt = {"status": "affected", "action_statement": _field(str(row.get("description") or ""), "Actualización recomendada") or "Actualice el componente a una versión corregida."}
        statements[(cve, purl)] = {"vulnerability": {"name": cve}, "products": [{"@id": purl}], **stmt}
    return {"@context": OPENVEX_CONTEXT, "@id": f"urn:uuid:{uuid.uuid4()}", "author": "Centinela AI", "role": "Security scanner",
            "timestamp": _now(), "version": 1, "statements": list(statements.values()),
            "properties": {"asset": asset_name, "reviewed_only": reviewed_only}}
