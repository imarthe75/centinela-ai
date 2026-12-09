"""Monitor continuo sobre SBOMs CycloneDX almacenados (ideas: Dependency-Track + OpenVEX, Apache-2.0; ADR-0027).

Reevalúa los archivos `.cdx.json` en `data/sboms/` sin re-clonar ni re-escanear repositorios:
- Evalúa políticas de licencias (`auditor_licenses.classify_license`).
- Extrae PURLs por ecosistema (`npm`, `PyPI`, `Maven`, `Go`, `Packagist`).
- Opcionalmente (`online=True`) consulta `auditor_sca_dependencies.query_osv_batch` y cruza contra
  CISA KEV / EPSS (`core/threat_intel.py`). En modo rápido (`online=False`, por omisión en API) solo
  evalúa licencias e inventario de PURLs: no consulta vulnerabilidades.

Honestidad del resultado (regla 1 de AGENTS.md): cada activo lleva `evaluation_status`:
  EVALUADO        el SBOM tiene componentes y se evaluó (y, en línea, OSV respondió para todos sus ecosistemas)
  NO_EVALUADO     el SBOM no tiene componentes (sin manifiesto reconocido, o Syft no encontró nada): «sin violaciones» NO
                  significa limpio
  PARCIAL         en línea, OSV falló para al menos un ecosistema del activo: sus vulnerabilidades pueden estar incompletas
Los archivos `.cdx.json` ilegibles se listan en `unreadable_sboms` (y se registran en el log), nunca se omiten en silencio.
"""
import json
import logging
import os
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

from auditors import auditor_licenses, sbom_export

logger = logging.getLogger("centinela.sbom_monitor")

EVALUADO, NO_EVALUADO, PARCIAL = "EVALUADO", "NO_EVALUADO", "PARCIAL"

_PURL_ECOSYSTEM = {
    "pypi": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "golang": "Go",
    "composer": "Packagist",
}


def parse_purl(purl: str) -> Optional[Tuple[str, str, str]]:
    """Convierte un PURL (`pkg:type/ns/name@version`) a `(ecosystem_osv, package_name, version)`."""
    raw = str(purl or "").strip()
    if not raw.startswith("pkg:"):
        return None
    body = raw[4:].split("?", 1)[0].split("#", 1)[0]
    if "@" not in body or "/" not in body:
        return None
    coord, version = body.rsplit("@", 1)
    ptype, rest = coord.split("/", 1)
    eco = _PURL_ECOSYSTEM.get(ptype.lower())
    if not eco or not version:
        return None
    rest = unquote(rest)
    if eco == "Maven" and "/" in rest:
        grp, art = rest.split("/", 1)
        name = f"{grp}:{art}"
    else:
        name = rest
    return eco, name, unquote(version)


def _component_license(comp: Dict[str, Any]) -> str:
    vals: List[str] = []
    for item in comp.get("licenses") or []:
        if not isinstance(item, dict):
            continue
        lic = item.get("license")
        if isinstance(lic, dict) and (lic.get("id") or lic.get("name")):
            vals.append(str(lic.get("id") or lic.get("name")))
        elif item.get("expression"):
            vals.append(str(item["expression"]))
    return " AND ".join(vals) if vals else ""


def _load_sbom_assets(
    sbom_dir: Optional[str] = None,
    asset_filter: Optional[str] = None,
    unreadable: Optional[List[str]] = None,
) -> List[Tuple[str, Dict[str, Any]]]:
    """SBOMs legibles como `(activo, documento)`. Los ilegibles se registran en el log y se añaden a `unreadable`."""
    d = sbom_dir or sbom_export.SBOM_DIR
    if not os.path.isdir(d):
        return []
    docs: List[Tuple[str, Dict[str, Any]]] = []
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".cdx.json"):
            continue
        p = os.path.join(d, fn)
        try:
            with open(p, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
            if not isinstance(doc, dict):
                raise ValueError("el documento CycloneDX no es un objeto JSON")
        except (OSError, ValueError) as exc:
            logger.error("sbom_monitor: SBOM ilegible %s: %s", p, exc, exc_info=True)
            if unreadable is not None:
                unreadable.append(fn)
            continue
        asset = next(
            (prop.get("value") for prop in (doc.get("metadata") or {}).get("properties") or []
             if prop.get("name") == "centinela:asset"),
            fn,
        )
        if asset_filter and asset != asset_filter:
            continue
        docs.append((str(asset), doc))
    return docs


def _collect_sbom_entry(
    asset: str,
    doc: Dict[str, Any],
    online: bool,
    by_eco: Dict[str, set],
) -> Dict[str, Any]:
    comps = doc.get("components") or []
    license_risks: Dict[str, List[str]] = {}
    purls: List[Tuple[str, str, str]] = []
    for comp in comps:
        if comp.get("type") in ("file", "data"):
            continue
        cname = str(comp.get("name") or "?")
        cver = str(comp.get("version") or "?")
        lic = _component_license(comp)
        cat = auditor_licenses.classify_license(lic)
        if cat in auditor_licenses.RULES:
            license_risks.setdefault(cat, []).append(f"{cname}@{cver} ({lic or 'sin licencia'})")
        parsed = parse_purl(str(comp.get("purl") or ""))
        if parsed:
            purls.append(parsed)
            if online:
                eco, pkg, ver = parsed
                by_eco.setdefault(eco, set()).add((pkg, ver))

    return {
        "asset_name": asset,
        "generated_at": (doc.get("metadata") or {}).get("timestamp"),
        "component_count": len(comps),
        "purl_count": len(purls),
        "license_violations": [
            {
                "rule_id": auditor_licenses.RULES[cat][0],
                "severity": auditor_licenses.RULES[cat][1],
                "category": cat,
                "count": len(pkgs),
                "packages": sorted(set(pkgs))[:25],
            }
            for cat, pkgs in sorted(license_risks.items())
        ],
        "purls": purls,
        "evaluation_status": EVALUADO if comps else NO_EVALUADO,
        "evaluation_note": "" if comps else "SBOM sin componentes: no hay nada que evaluar; no equivale a «sin riesgos».",
        "vulnerabilities": [],
    }


def _enrich_online_osv(asset_entries: List[Dict[str, Any]], by_eco: Dict[str, set]) -> str:
    from auditors import auditor_sca_dependencies
    from core import threat_intel
    from core.ssvc import evaluate_ssvc

    osv_by_eco: Dict[str, Optional[Dict[Tuple[str, str], List[Dict[str, Any]]]]] = {}
    any_failed = False
    for eco, deps in by_eco.items():
        res = auditor_sca_dependencies.query_osv_batch(sorted(deps), eco)
        osv_by_eco[eco] = res
        if res is None:
            any_failed = True

    kev_set = threat_intel.get_cisa_kev_set()
    all_cves = sorted({
        v["cve"]
        for res in osv_by_eco.values() if res
        for vlist in res.values()
        for v in vlist
        if str(v.get("cve", "")).startswith("CVE-")
    })
    epss_map = threat_intel.get_epss_scores(all_cves) if all_cves else {}

    for entry in asset_entries:
        vulns = []
        for eco, pkg, ver in entry["purls"]:
            res = osv_by_eco.get(eco) or {}
            for v in res.get((pkg, ver), []):
                cve = v["cve"]
                is_kev = cve in kev_set
                raw_epss = epss_map.get(cve)
                epss = float(raw_epss) if raw_epss is not None else None
                ssvc = evaluate_ssvc(is_kev, epss, v["severity"], cve_id=cve, scan_engine="sca-native")
                vulns.append({
                    "ecosystem": eco, "package": pkg, "version": ver,
                    "cve_id": cve, "severity": v["severity"], "fixed_version": v["fixed_version"],
                    "malicious": bool(v.get("malicious")), "is_cisa_kev": is_kev,
                    "epss_score": epss, "ssvc_decision": ssvc["decision"],
                })
        entry["vulnerabilities"] = vulns
        failed_ecos = sorted({eco for eco, _pkg, _ver in entry["purls"] if osv_by_eco.get(eco) is None})
        if failed_ecos and entry["evaluation_status"] == EVALUADO:
            entry["evaluation_status"] = PARCIAL
            entry["evaluation_note"] = ("OSV no respondió para " + ", ".join(failed_ecos)
                                        + ": las vulnerabilidades de esos ecosistemas no se consultaron.")

    return "partial_error" if any_failed else "ok"


def monitor_sboms(
    sbom_dir: Optional[str] = None,
    asset_name: Optional[str] = None,
    online: bool = False,
    allowed_assets: Optional[List[str]] = None,
    allows_fn=None,
) -> Dict[str, Any]:
    """Evalúa los SBOMs almacenados contra políticas de licencia y opcionalmente OSV en vivo."""
    unreadable: List[str] = []
    docs = _load_sbom_assets(sbom_dir=sbom_dir, asset_filter=asset_name, unreadable=unreadable)
    if allows_fn is not None:
        docs = [(a, d) for a, d in docs if allows_fn(a)]
    elif allowed_assets is not None:
        allowed_set = set(allowed_assets)
        docs = [(a, d) for a, d in docs if a in allowed_set]

    by_eco: Dict[str, set] = {}
    asset_entries = [_collect_sbom_entry(asset, doc, online, by_eco) for asset, doc in docs]

    if not online:
        osv_status = "skipped_offline"
    elif not by_eco:
        osv_status = "no_purls"
    else:
        osv_status = _enrich_online_osv(asset_entries, by_eco)
    for entry in asset_entries:
        entry.pop("purls", None)

    return {
        "mode": "online_osv" if online else "offline_policy",
        "osv_status": osv_status,
        "assets_scanned": len(asset_entries),
        "assets_evaluated": sum(1 for a in asset_entries if a["evaluation_status"] == EVALUADO),
        "assets_not_evaluated": sum(1 for a in asset_entries if a["evaluation_status"] == NO_EVALUADO),
        "assets_partial": sum(1 for a in asset_entries if a["evaluation_status"] == PARCIAL),
        "unreadable_sboms": unreadable,
        "assets_with_license_violations": sum(1 for a in asset_entries if a["license_violations"]),
        "assets_with_vulnerabilities": sum(1 for a in asset_entries if a["vulnerabilities"]),
        "assets": asset_entries,
    }
