"""
Análisis estático de binarios móviles (.apk, .aab, .ipa) mediante MobSF en perfil opcional (`--profile mobile-mast`).

Solo ejecuta análisis estático (manifiesto compilado, certificados, ATS/red, bytecode y librerías).
No automatiza análisis dinámico/Frida porque requiere emulador Android con KVM o dispositivo físico conectado.
"""
import hashlib
import logging
import os
import re
import shutil
import threading
import urllib.parse
import zipfile
from typing import Any, Dict, List, Optional, Tuple

import requests

from core import db_manager, deduplication_engine

logger = logging.getLogger("centinela.mobsf")

MOBILE_UPLOAD_ROOT = os.getenv("UPLOADED_MOBILE_BINARIES_DIR", "/app/data/uploaded_mobile_binaries")
MAX_BINARY_BYTES = 250 * 1024 * 1024
ALLOWED_EXTENSIONS = (".apk", ".aab", ".ipa")
DEFAULT_ALLOWED_HOSTS = {"centinela-mobsf", "127.0.0.1", "localhost", "::1"}
_scan_lock = threading.Lock()


class MobSFRejected(ValueError):
    """Archivo binario o parámetros inválidos (respuesta HTTP 400/413)."""


class MobSFUnavailable(RuntimeError):
    """MobSF no está configurado o no responde (respuesta HTTP 503)."""


def asset_name_for(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]+", "-", (name or "").strip()).strip("-.")
    if not clean:
        raise MobSFRejected("Nombre de activo inválido.")
    return clean if clean.startswith("Mobile/") else f"Mobile/{clean}"


def _slug(asset_name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "__", asset_name)


def validate_mobsf_url(raw_url: str) -> str:
    """Valida URL de MobSF fail-closed contra SSRF (solo http/https y hosts permitidos)."""
    url = (raw_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise MobSFUnavailable("MOBSF_URL inválida o no configurada.")
    extra_hosts = {
        h.strip().lower()
        for h in os.getenv("MOBSF_ALLOWED_HOSTS", "").split(",")
        if h.strip()
    }
    allowed = DEFAULT_ALLOWED_HOSTS | extra_hosts
    if parsed.hostname.lower() not in allowed:
        raise MobSFUnavailable(
            f"Host MobSF no autorizado ({parsed.hostname}); agrégalo a MOBSF_ALLOWED_HOSTS si es intencional."
        )
    return url


def mobsf_config() -> Tuple[str, str]:
    """Devuelve (base_url, api_key) validados o lanza MobSFUnavailable."""
    api_key = (os.getenv("MOBSF_API_KEY") or "").strip()
    if not api_key:
        raise MobSFUnavailable(
            "MOBSF_API_KEY no configurada. Activa el servicio con `docker compose --profile mobile-mast up -d centinela-mobsf`."
        )
    base_url = validate_mobsf_url(os.getenv("MOBSF_URL", "http://centinela-mobsf:8000"))
    return base_url, api_key


def validate_mobile_binary(file_path: str, filename: str) -> str:
    """Verifica extensión (.apk/.aab/.ipa), tamaño y estructura ZIP básica."""
    low = (filename or "").lower()
    ext = next((e for e in ALLOWED_EXTENSIONS if low.endswith(e)), "")
    if not ext:
        raise MobSFRejected("Extensión no soportada; sube un archivo .apk, .aab o .ipa.")
    if not os.path.isfile(file_path):
        raise MobSFRejected("El archivo binario no existe.")
    size = os.path.getsize(file_path)
    if size <= 0:
        raise MobSFRejected("El binario móvil está vacío.")
    if size > MAX_BINARY_BYTES:
        raise MobSFRejected("El binario móvil excede el límite de 250 MB.")
    if not zipfile.is_zipfile(file_path):
        raise MobSFRejected("El binario móvil no tiene estructura ZIP/APK/IPA válida.")
    return ext


def check_mobsf_health(timeout: float = 3.0) -> Dict[str, Any]:
    """Comprueba estado real de MobSF si MOBSF_API_KEY está configurada."""
    api_key = (os.getenv("MOBSF_API_KEY") or "").strip()
    if not api_key:
        return {"configured": False, "online": False, "status": "Module Off (optional --profile mobile-mast)"}
    try:
        base_url = validate_mobsf_url(os.getenv("MOBSF_URL", "http://centinela-mobsf:8000"))
        resp = requests.get(
            f"{base_url}/api/v1/scans",
            headers={"Authorization": api_key},
            params={"page": 1, "page_size": 1},
            timeout=timeout,
            allow_redirects=False,
        )
        if resp.status_code == 200:
            return {"configured": True, "online": True, "status": "Online"}
        return {"configured": True, "online": False, "status": f"Offline (HTTP {resp.status_code})"}
    except (MobSFUnavailable, requests.RequestException) as exc:
        return {"configured": True, "online": False, "status": f"Offline ({type(exc).__name__})"}


def _auth_headers(api_key: str) -> Dict[str, str]:
    return {"Authorization": api_key, "X-Mobsf-Api-Key": api_key}


def upload_binary(base_url: str, api_key: str, file_path: str, filename: str, timeout: int = 120) -> Dict[str, Any]:
    with open(file_path, "rb") as fh:
        resp = requests.post(
            f"{base_url}/api/v1/upload",
            headers=_auth_headers(api_key),
            files={"file": (filename, fh, "application/octet-stream")},
            timeout=timeout,
            allow_redirects=False,
        )
    if resp.status_code != 200:
        raise MobSFUnavailable(f"MobSF upload falló (HTTP {resp.status_code}): {resp.text[:200]}")
    data = resp.json()
    if not data.get("hash"):
        raise MobSFUnavailable("MobSF upload no devolvió hash del binario.")
    return data


def trigger_static_scan(base_url: str, api_key: str, upload_info: Dict[str, Any], timeout: int = 300) -> Dict[str, Any]:
    resp = requests.post(
        f"{base_url}/api/v1/scan",
        headers=_auth_headers(api_key),
        data={
            "scan_type": upload_info.get("scan_type", ""),
            "file_name": upload_info.get("file_name", ""),
            "hash": upload_info["hash"],
        },
        timeout=timeout,
        allow_redirects=False,
    )
    if resp.status_code != 200:
        raise MobSFUnavailable(f"MobSF scan falló (HTTP {resp.status_code}): {resp.text[:200]}")
    return resp.json()


def fetch_report_json(base_url: str, api_key: str, scan_hash: str, timeout: int = 120) -> Dict[str, Any]:
    resp = requests.post(
        f"{base_url}/api/v1/report_json",
        headers=_auth_headers(api_key),
        data={"hash": scan_hash},
        timeout=timeout,
        allow_redirects=False,
    )
    if resp.status_code != 200:
        raise MobSFUnavailable(f"MobSF report_json falló (HTTP {resp.status_code}): {resp.text[:200]}")
    return resp.json()


_SEV_MAP = {
    "high": "HIGH",
    "critical": "CRITICAL",
    "warning": "MEDIUM",
    "medium": "MEDIUM",
    "info": "LOW",
    "low": "LOW",
}


def _norm_sev(raw: Any, default: str = "MEDIUM") -> str:
    return _SEV_MAP.get(str(raw or "").strip().lower(), default)


def _norm_manifest(report: Dict[str, Any], binary_name: str, out: List[Dict[str, Any]]) -> None:
    manifest = report.get("manifest_analysis") or {}
    items = manifest.get("manifest_findings") if isinstance(manifest, dict) else manifest
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict) or str(item.get("severity", "")).lower() == "info":
            continue
        title = item.get("title") or item.get("name") or item.get("rule") or "Hallazgo en manifiesto móvil"
        out.append({
            "cve_id": "MOBSF-MANIFEST",
            "severity": _norm_sev(item.get("severity")),
            "location": f"{binary_name}:manifest:{item.get('name') or title}"[:220],
            "description": f"[MobSF Manifest] {title}. {item.get('description') or ''}".strip(),
        })


def _norm_code(report: Dict[str, Any], binary_name: str, out: List[Dict[str, Any]]) -> None:
    code_block = report.get("code_analysis") or {}
    items = code_block.get("findings") if isinstance(code_block, dict) else code_block
    if not isinstance(items, dict):
        return
    for rule_key, entry in items.items():
        if not isinstance(entry, dict):
            continue
        meta = entry.get("metadata") or {}
        files = entry.get("files") or {}
        loc = next(iter(files.keys()), str(rule_key)) if isinstance(files, dict) else str(rule_key)
        out.append({
            "cve_id": "MOBSF-CODE",
            "severity": _norm_sev(meta.get("severity") or entry.get("severity")),
            "location": f"{binary_name}:code:{rule_key}:{loc}"[:220],
            "description": f"[MobSF Code] {rule_key}: {meta.get('description') or entry.get('description') or rule_key}".strip(),
        })


def _norm_cert_and_net(report: Dict[str, Any], binary_name: str, out: List[Dict[str, Any]]) -> None:
    cert = report.get("certificate_analysis") or {}
    cert_items = cert.get("certificate_findings") if isinstance(cert, dict) else cert
    for item in cert_items if isinstance(cert_items, list) else []:
        if isinstance(item, (list, tuple)) and len(item) >= 3:
            sev_raw, title, desc = item[0], item[1], item[2]
        elif isinstance(item, dict):
            sev_raw, title, desc = item.get("severity"), item.get("title") or "Certificado", item.get("description") or ""
        else:
            continue
        if str(sev_raw or "").lower() not in ("secure", "info", "good"):
            out.append({
                "cve_id": "MOBSF-CERT",
                "severity": _norm_sev(sev_raw, "HIGH"),
                "location": f"{binary_name}:cert:{title}"[:220],
                "description": f"[MobSF Certificate] {title}: {desc}".strip(),
            })

    net = report.get("network_security") or {}
    net_items = net.get("network_findings") if isinstance(net, dict) else net
    for item in net_items if isinstance(net_items, list) else []:
        if isinstance(item, dict) and str(item.get("severity", "")).lower() not in ("secure", "info"):
            out.append({
                "cve_id": "MOBSF-NETWORK",
                "severity": _norm_sev(item.get("severity"), "HIGH"),
                "location": f"{binary_name}:network:{item.get('scope') or 'config'}"[:220],
                "description": f"[MobSF Network] {item.get('description') or item.get('title') or 'Configuración de red insegura'}",
            })


def _norm_ios_and_binary(report: Dict[str, Any], binary_name: str, out: List[Dict[str, Any]]) -> None:
    ats = report.get("ats_analysis") or {}
    ats_items = ats.get("ats_findings") if isinstance(ats, dict) else ats
    for item in ats_items if isinstance(ats_items, list) else []:
        if isinstance(item, dict) and str(item.get("severity", "")).lower() not in ("secure", "info"):
            out.append({
                "cve_id": "MOBSF-IOS-ATS",
                "severity": _norm_sev(item.get("severity"), "HIGH"),
                "location": f"{binary_name}:ios_ats:{item.get('issue') or 'Info.plist'}"[:220],
                "description": f"[MobSF iOS ATS] {item.get('issue') or ''}: {item.get('description') or ''}".strip(),
            })

    binary = report.get("binary_analysis") or {}
    bin_items = binary.get("findings") if isinstance(binary, dict) else binary
    if isinstance(bin_items, dict):
        for flag_name, entry in bin_items.items():
            sev_raw = str(entry.get("severity") or "").lower() if isinstance(entry, dict) else ""
            if sev_raw not in ("secure", "info", "good", ""):
                out.append({
                    "cve_id": "MOBSF-BINARY",
                    "severity": _norm_sev(sev_raw),
                    "location": f"{binary_name}:binary:{flag_name}"[:220],
                    "description": f"[MobSF Binary] {flag_name}: {entry.get('description') or entry.get('detailed_desc') or ''}".strip(),
                })


def normalize_mobsf_report(report: Dict[str, Any], binary_name: str) -> List[Dict[str, Any]]:
    """Normaliza secciones del JSON estático de MobSF hacia reglas MOBSF-*."""
    findings: List[Dict[str, Any]] = []
    if not isinstance(report, dict):
        return findings
    _norm_manifest(report, binary_name, findings)
    _norm_code(report, binary_name, findings)
    _norm_cert_and_net(report, binary_name, findings)
    _norm_ios_and_binary(report, binary_name, findings)
    return findings


def register_binary_asset(asset_name: str, criticality: str, stored_path: str) -> str:
    with db_manager.get_db_cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.infra_inventory (asset_name, asset_type, endpoint, criticality, status)
            VALUES (%s, 'Mobile-Binary', %s, %s, 'monitored')
            ON CONFLICT (asset_name) DO UPDATE SET endpoint = EXCLUDED.endpoint, criticality = EXCLUDED.criticality
            RETURNING id::text
            """,
            (asset_name, stored_path, criticality),
        )
        return str(cur.fetchone()[0])


def ingest_and_scan_binary(
    tmp_path: str,
    original_filename: str,
    raw_asset_name: str,
    criticality: str = "MEDIUM",
) -> Dict[str, Any]:
    """Valida, resguarda en data/uploaded_mobile_binaries/, ejecuta MobSF estático y persiste hallazgos."""
    ext = validate_mobile_binary(tmp_path, original_filename)
    base_url, api_key = mobsf_config()
    health = check_mobsf_health(timeout=3.0)
    if not health.get("online"):
        raise MobSFUnavailable(f"MobSF no responde en {base_url} ({health.get('status')}).")

    asset_name = asset_name_for(raw_asset_name)
    slug = _slug(asset_name)
    dest_dir = os.path.join(MOBILE_UPLOAD_ROOT, slug)
    os.makedirs(dest_dir, exist_ok=True)
    safe_fn = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.basename(original_filename)) or f"app{ext}"
    dest_path = os.path.join(dest_dir, safe_fn)
    shutil.copy2(tmp_path, dest_path)

    with open(dest_path, "rb") as fh:
        sha256 = hashlib.sha256(fh.read()).hexdigest()

    asset_id = register_binary_asset(asset_name, criticality, dest_path)
    with _scan_lock:
        upload_info = upload_binary(base_url, api_key, dest_path, safe_fn)
        trigger_static_scan(base_url, api_key, upload_info)
        report = fetch_report_json(base_url, api_key, upload_info["hash"])

    findings = normalize_mobsf_report(report, safe_fn)
    try:
        active_fps = set()
        with db_manager.get_db_cursor() as cur:
            for item in findings:
                active_fps.add(
                    deduplication_engine.calculate_fingerprint(
                        asset_id, item["cve_id"], item["location"]
                    )
                )
                deduplication_engine.log_finding_deduplicated(
                    cur,
                    asset_id,
                    item["cve_id"],
                    item["severity"],
                    item["description"],
                    "mobsf-static",
                    url_path=item["location"],
                    open_status="OPEN",
                    preserve_status=True,
                )
            deduplication_engine.reconcile_resolved_findings(
                cur, asset_id, "mobsf-static", active_fps
            )
    except Exception as exc:
        logger.error("Error persistiendo hallazgos MobSF para %s: %s", asset_name, exc, exc_info=True)
        raise

    return {
        "asset_id": asset_id,
        "asset_name": asset_name,
        "filename": safe_fn,
        "sha256": sha256,
        "mobsf_hash": upload_info["hash"],
        "findings_count": len(findings),
    }
