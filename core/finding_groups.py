"""Correlación Cross-Engine / Finding Groups en lectura (idea: DefectDojo, BSD-3-Clause; ADR-0027).

Agrupa hallazgos equivalentes detectados por múltiples motores (p. ej. un mismo secreto visto por
`sast-native`, `semgrep`, `trufflehog`, `sonarqube` y `standards-audit`, o un mismo CVE reportado
por `sca-native` y `nuclei`) en un único grupo canónico sin alterar `fingerprint_hash` en PostgreSQL.
"""
import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple

from core.ssvc import evaluate_ssvc, ssvc_priority

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_PATH_LINE_RE = re.compile(r"^(?P<path>[^\s:][^:]*?):(?P<line>\d+)$")
_DESC_FILE_RE = re.compile(r"(?:\*\*(?:Archivo|Ubicaci[oó]n|File)\*\*[:\s]*`?|Archivo:\s*`?)([^\s`\n:]+)", re.IGNORECASE)
_DESC_LINE_RE = re.compile(r"(?:L[ií]nea|Line)[:\s]*(\d+)", re.IGNORECASE)

_SEV_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "INFORMATIONAL": 1}

_FAMILY_RULES: Tuple[Tuple[str, re.Pattern], ...] = (
    ("SECRETS", re.compile(r"(HARDCODED-SECRET|CONFIG-(?:JWT-)?SECRET|SECRETS-|TRUFFLEHOG-|SECRET|API[-_]?KEY|PASSWORD-IN-|S2068|S6418|S6290)", re.I)),
    ("SQLI", re.compile(r"(SQL-INJECTION|SQLI|S3649|S2077)", re.I)),
    ("CMDI", re.compile(r"(CMD-INJECTION|COMMAND-INJECTION|SUBPROCESS.*SHELL|S4721|S2076)", re.I)),
    ("CODE_EVAL", re.compile(r"(CODE-INJECTION-EVAL|EVAL-INJECTION|S1523)", re.I)),
    ("PATH_TRAVERSAL", re.compile(r"(PATH-TRAVERSAL|S2083)", re.I)),
    ("XSS", re.compile(r"(XSS|BYPASS-SECURITY-TRUST|INNERHTML|S5131)", re.I)),
    ("AUTHZ", re.compile(r"(^AUTHZ-|POTENTIAL-IDOR|BACKDOOR-SANDBOX|PREAUTHORIZE|S4502|S5122)", re.I)),
    ("CRYPTO", re.compile(r"(WEAK-CRYPTO|CRYPTO-CBC|INSECURE-RANDOM|S4426|S5542|S4790|S2245)", re.I)),
    ("SSRF", re.compile(r"(SSRF|S5144)", re.I)),
    ("XXE", re.compile(r"(XXE|S2755)", re.I)),
    ("DESERIALIZATION", re.compile(r"(DESERIAL|PICKLE|YAML-LOAD|S5135)", re.I)),
)


def canonical_family(cve_id: str, scan_engine: str = "") -> str:
    """Normaliza el identificador de regla/CVE a una familia canónica independiente del motor."""
    raw = str(cve_id or "").strip()
    m = _CVE_RE.search(raw)
    if m:
        return m.group(0).upper()
    upper = raw.upper()
    for fam, rx in _FAMILY_RULES:
        if rx.search(upper):
            return fam
    if scan_engine and str(scan_engine).lower() == "trufflehog":
        return "SECRETS"
    return upper or "UNKNOWN"


def normalize_file_path(path: str) -> str:
    p = str(path or "").strip().replace("\\", "/")
    for prefix in ("/app/", "./"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    return p.lstrip("/")


def extract_file_and_line(finding: Dict[str, Any]) -> Tuple[str, int]:
    """Extrae `(file_path_normalizado, line)` desde `url_path`/`file`/`line` o `description`."""
    if finding.get("file"):
        return normalize_file_path(str(finding["file"])), int(finding.get("line") or 0)

    url_path = str(finding.get("url_path") or "").strip()
    m = _PATH_LINE_RE.match(url_path)
    if m:
        return normalize_file_path(m.group("path")), int(m.group("line"))

    if url_path and not url_path.startswith(("http://", "https://")):
        return normalize_file_path(url_path), int(finding.get("line") or 0)

    desc = str(finding.get("description") or "")
    mf = _DESC_FILE_RE.search(desc)
    ml = _DESC_LINE_RE.search(desc)
    if mf:
        return normalize_file_path(mf.group(1)), int(ml.group(1)) if ml else 0

    return url_path, int(finding.get("line") or 0)


def canonical_group_key(finding: Dict[str, Any]) -> str:
    """Clave canónica estable por `(activo, archivo, ventana_de_5_lineas, familia)`."""
    asset = str(finding.get("asset_id") or finding.get("asset_name") or "").strip()
    family = canonical_family(str(finding.get("cve_id") or ""), str(finding.get("scan_engine") or ""))
    file_path, line = extract_file_and_line(finding)
    bucket = line // 5 if line > 0 else 0
    raw = f"{asset}|{file_path.lower()}|{bucket}|{family}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"{family}:{digest}"


def _epss_or_none(value: Any) -> Optional[float]:
    """EPSS como float, o None cuando la fila aún no tiene dato (nunca se inventa un valor)."""
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _effective_sev(finding: Dict[str, Any]) -> str:
    return str(finding.get("real_severity") or finding.get("severity") or "MEDIUM").upper()


def group_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Agrupa una lista de hallazgos en Finding Groups cross-engine ordenados por prioridad."""
    buckets: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        key = canonical_group_key(f)
        family = canonical_family(str(f.get("cve_id") or ""), str(f.get("scan_engine") or ""))
        file_path, line = extract_file_and_line(f)
        eff_sev = _effective_sev(f)
        ssvc = evaluate_ssvc(
            is_cisa_kev=bool(f.get("is_cisa_kev")),
            epss_score=_epss_or_none(f.get("epss_score")),
            effective_severity=eff_sev,
            cve_id=str(f.get("cve_id") or ""),
            scan_engine=str(f.get("scan_engine") or ""),
            asset_criticality=str(f.get("criticality") or "medium"),
            reachability_status=str(f.get("reachability_status") or "UNKNOWN"),
        )
        entry = buckets.get(key)
        fid = str(f.get("id") or "")
        engine = str(f.get("scan_engine") or f.get("detection_engine") or "unknown")
        cve_id = str(f.get("cve_id") or "")
        if entry is None:
            buckets[key] = {
                "group_key": key,
                "family": family,
                "asset_id": str(f.get("asset_id") or ""),
                "asset_name": str(f.get("asset_name") or ""),
                "file_path": file_path,
                "line": line,
                "primary_finding_id": fid,
                "primary_cve_id": cve_id,
                "member_ids": [fid] if fid else [],
                "cve_ids": [cve_id] if cve_id else [],
                "engines": [engine],
                "duplicate_count": 1,
                "effective_severity": eff_sev,
                "ssvc_decision": ssvc["decision"],
                "ssvc_rationale": ssvc["rationale"],
                "status": str(f.get("status") or "OPEN"),
                "is_cisa_kev": bool(f.get("is_cisa_kev")),
                "max_epss_score": _epss_or_none(f.get("epss_score")),
                "_primary_score": (_SEV_RANK.get(eff_sev, 0), ssvc_priority(ssvc["decision"])),
            }
            continue

        if fid and fid not in entry["member_ids"]:
            entry["member_ids"].append(fid)
        if cve_id and cve_id not in entry["cve_ids"]:
            entry["cve_ids"].append(cve_id)
        if engine not in entry["engines"]:
            entry["engines"].append(engine)
        entry["duplicate_count"] += 1
        entry["is_cisa_kev"] = entry["is_cisa_kev"] or bool(f.get("is_cisa_kev"))
        known = [x for x in (entry["max_epss_score"], _epss_or_none(f.get("epss_score"))) if x is not None]
        entry["max_epss_score"] = max(known) if known else None

        cand_score = (_SEV_RANK.get(eff_sev, 0), ssvc_priority(ssvc["decision"]))
        if cand_score > entry["_primary_score"]:
            entry["_primary_score"] = cand_score
            entry["primary_finding_id"] = fid
            entry["primary_cve_id"] = cve_id
            entry["effective_severity"] = eff_sev
            entry["ssvc_decision"] = ssvc["decision"]
            entry["ssvc_rationale"] = ssvc["rationale"]
            if line and not entry["line"]:
                entry["line"] = line

    out = []
    for g in buckets.values():
        g.pop("_primary_score", None)
        out.append(g)

    out.sort(
        key=lambda g: (
            ssvc_priority(g["ssvc_decision"]),
            _SEV_RANK.get(g["effective_severity"], 0),
            g["duplicate_count"],
        ),
        reverse=True,
    )
    return out
