"""
Centinela Native Software Composition Analysis (SCA) & Dependency Auditor
Parses package manifests (requirements.txt, package.json) to detect vulnerable dependencies and security risks.
"""
import os
import json
import re
import threading
import requests
from typing import List, Dict, Any, Optional, Tuple
from core import db_manager
from core.scan_outcome import ScanOutcome

_active_outcome_tls = threading.local()

OSV_API_BASE = "https://api.osv.dev/v1"
OSV_TIMEOUT = 15

# Fallback only: used when OSV.dev is unreachable (offline environment, outage). OSV is the
# primary, live-updated source (queried per real installed version) -- this tiny static table
# existed before that integration and is kept only so a network outage doesn't mean zero SCA
# coverage, not as the main source of truth.
KNOWN_VULNERABLE_PACKAGES = {
    "requests": [("<2.31.0", "CVE-2023-32681", "HIGH", "Unintended leak of Proxy-Authorization header")],
    "urllib3": [("<1.26.17", "CVE-2023-45803", "MEDIUM", "Request body not stripped on HTTP redirect")],
    "jinja2": [("<3.1.3", "CVE-2024-22195", "MEDIUM", "Cross-site scripting (XSS) vulnerability in xmlattr filter")],
    "pyyaml": [("<5.4", "CVE-2020-14343", "CRITICAL", "Arbitrary Code Execution via FullLoader")],
    "cryptography": [("<41.0.6", "CVE-2023-49083", "HIGH", "NULL pointer dereference in PKCS12 parsing")],
    "express": [("<4.19.2", "CVE-2024-29041", "HIGH", "Open redirect vulnerability in express.static")],
    "axios": [("<1.7.4", "CVE-2024-39338", "HIGH", "Server-Side Request Forgery via relative URL manipulation")]
}

_OSV_SEVERITY_MAP = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW"}


def _osv_cvss_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _osv_severity(vuln: Dict[str, Any]) -> str:
    """
    Real bug fixed 2026-08-13: OSV.dev's severity[].score field, for type CVSS_V3/CVSS_V4 (the
    overwhelming majority of real entries), is the CVSS *vector string* itself (e.g.
    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N"), not a plain number -- the previous code did
    `float(sev["score"])` on that string, which raises on every single real call, caught and
    logged as a warning, silently falling through to database_specific.severity (often absent)
    and defaulting to a flat "MEDIUM" for every SCA finding regardless of real severity. That's
    not a cosmetic bug for a security platform whose main job is prioritizing findings -- it
    directly skewed the CRS score, SLA deadline (severity-keyed), and every "critical/high count"
    KPI on the dashboard. Fixed with the `cvss` library (real CVSS v2/v3/v4 base-score
    calculation from the actual vector, not a heuristic guess).
    """
    from cvss import CVSS2, CVSS3, CVSS4
    for sev in vuln.get("severity", []) or []:
        raw = sev.get("score")
        sev_type = str(sev.get("type", "")).upper()
        try:
            if sev_type == "CVSS_V4" or (isinstance(raw, str) and raw.startswith("CVSS:4")):
                return _osv_cvss_to_severity(CVSS4(raw).base_score)
            if sev_type == "CVSS_V3" or (isinstance(raw, str) and raw.startswith("CVSS:3")):
                return _osv_cvss_to_severity(CVSS3(raw).base_score)
            if sev_type == "CVSS_V2" or (isinstance(raw, str) and raw.startswith("CVSS:2") or raw.startswith("AV:")):
                return _osv_cvss_to_severity(CVSS2(raw).base_score)
            if isinstance(raw, (int, float)) or (isinstance(raw, str) and raw.replace(".", "", 1).isdigit()):
                return _osv_cvss_to_severity(float(raw))
        except Exception as e:
            print(f"⚠️ [SCA-Auditor] Could not parse OSV severity score {raw!r} (type={sev_type}): {e}")
    db_sev = str(vuln.get("database_specific", {}).get("severity", "")).upper()
    if db_sev in _OSV_SEVERITY_MAP:
        return _OSV_SEVERITY_MAP[db_sev]
    return "MEDIUM"


def _osv_fixed_version(vuln: Dict[str, Any], ecosystem: str, pkg_name: str, installed_version: str = "") -> str:
    """
    Real bug fixed 2026-08-13: this only ever filtered `affected` blocks by ecosystem, never by
    package name. A single OSV advisory can legitimately cover MULTIPLE packages in the same
    ecosystem (e.g. a monorepo split into several npm packages, or a supply-chain advisory
    naming several affected names) -- without a name filter, this could silently return the
    "fixed" version belonging to a *different* package in the same advisory. Confirmed live:
    several axios findings reported "fixed_version" values (6.0.9, 7.1.5, 8.0.5, 8.5.23) that
    don't correspond to any axios release that has ever existed (axios has never reached even
    major version 2) -- a strong signal this was pulling another package's range.

    Second, deeper instance of the same class of bug, found live 2026-08-20 while verifying a
    post-remediation re-scan: a single advisory can ALSO have multiple `affected` blocks for the
    SAME package -- axios maintains two parallel release lines (a legacy 0.x line and the current
    1.x line), and GHSA-42h9-826w-cgv3 lists a separate introduced/fixed range for each. With the
    package-name filter alone (but no version-range containment check), this returned whichever
    matching block happened to come first in OSV's array -- for axios 1.16.0 it sometimes
    returned "0.33.0" (the 0.x line's fix), a version *lower* than what's already installed,
    which is meaningless as upgrade guidance. Now requires the installed version to actually fall
    inside a range's [introduced, fixed) bounds before using that range's fix; falls back to the
    old best-effort "first fixed version found" behavior if the installed version doesn't parse
    (some npm pre-release formats aren't valid PEP 440), since a rough answer beats a crash.
    """
    from packaging.version import Version, InvalidVersion
    try:
        installed = Version(installed_version) if installed_version else None
    except InvalidVersion:
        installed = None

    fallback = ""
    for affected in vuln.get("affected", []) or []:
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != ecosystem:
            continue
        if pkg.get("name") != pkg_name:
            continue
        for rng in affected.get("ranges", []) or []:
            # ECOSYSTEM/SEMVER ranges carry a real published version number (OSV uses ECOSYSTEM
            # for some registries, e.g. PyPI, and SEMVER for others, e.g. npm -- confirmed both
            # live). GIT-type ranges (same affected entry, different range) use commit hashes
            # for "fixed", which is meaningless as a "safe version to upgrade to" -- skip those.
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            introduced = None
            fixed = None
            for event in rng.get("events", []) or []:
                if "introduced" in event and event["introduced"] not in ("", "0"):
                    try:
                        introduced = Version(event["introduced"])
                    except InvalidVersion:
                        pass
                if "fixed" in event:
                    fallback = fallback or event["fixed"]
                    try:
                        fixed = Version(event["fixed"])
                    except InvalidVersion:
                        pass
            if fixed is None:
                continue
            if installed is None:
                return fallback  # can't check containment -- best-effort as before
            lower_ok = introduced is None or installed >= introduced
            if lower_ok and installed < fixed:
                return str(fixed)
    return fallback


MALICIOUS_FIXED_VERSION = "ninguna: retirar el paquete"


def is_malicious_advisory(vuln: Dict[str, Any]) -> bool:
    """OSV carries the OpenSSF Malicious Packages database as `MAL-*` entries: the package (version) itself is malware
    (typosquat, dependency confusion, hijacked maintainer), not a vulnerable library. There is no 'fixed version' and no
    CVSS; before this the entry fell to the generic MEDIUM default like any advisory without a score (ADR-0022 §2)."""
    ids = [str(vuln.get("id", ""))] + [str(a) for a in (vuln.get("aliases") or [])]
    return any(i.startswith("MAL-") for i in ids)


def minimal_safe_version(fixed_versions: List[str]) -> Tuple[str, bool]:
    """Smallest version that is at or above every known fix of one package: one upgrade instead of one per advisory
    (the idea behind OSV-Scanner's remediation guidance). `_osv_fixed_version` already picks, per advisory, the fix on
    the INSTALLED release line, so the maximum of those fixes is the answer as far as OSV knows.
    Returns (version, complete); complete=False when some advisory has no parseable fix (then the version is only a
    lower bound) and ("", False) when none parse."""
    from packaging.version import InvalidVersion, Version
    best, complete = None, True
    for raw in fixed_versions:
        try:
            v = Version(str(raw).strip().lstrip("v"))
        except (InvalidVersion, TypeError):
            complete = False
            continue
        if best is None or v > best:
            best = v
    return (str(best), complete) if best is not None else ("", False)


def verify_upgrade_targets(targets: Dict[str, str], ecosystem: str, max_rounds: int = 3) -> Dict[str, Tuple[str, str]]:
    """{package: (version, state)} with state "clean" (OSV reports nothing for that version), "still_vulnerable" (after
    `max_rounds` the target still has advisories) or "unverified" (OSV unreachable). Each round moves a still-vulnerable
    target up to the highest fix OSV gives FOR THAT TARGET; one batched query per round for all packages."""
    out: Dict[str, Tuple[str, str]] = {}
    pending = {n: t for n, t in targets.items() if t}
    for _ in range(max_rounds):
        if not pending:
            break
        res = query_osv_batch(list(pending.items()), ecosystem)
        if res is None:
            out.update({n: (t, "unverified") for n, t in pending.items()})
            return out
        nxt: Dict[str, str] = {}
        for name, target in pending.items():
            vulns = res.get((name, target), [])
            if not vulns:
                out[name] = (target, "clean")
                continue
            new_target, _complete = minimal_safe_version([v["fixed_version"] for v in vulns if not v.get("malicious")])
            if not new_target or minimal_safe_version([new_target, target])[0] == target:   # never moves down or stays
                out[name] = (target, "still_vulnerable")
            else:
                nxt[name] = new_target
        pending = nxt
    out.update({n: (t, "still_vulnerable") for n, t in pending.items()})
    return out


def _osv_cve_id(vuln: Dict[str, Any]) -> str:
    for alias in vuln.get("aliases", []) or []:
        if alias.startswith("CVE-"):
            return alias
    return vuln.get("id", "UNKNOWN")


def query_osv_batch(deps: List[Tuple[str, str]], ecosystem: str):
    """
    Queries OSV.dev (osv.dev — the Open Source Vulnerability database backing GitHub's own
    dependency alerts, aggregating NVD/GHSA/PyPA/npm advisories) for every (package, version)
    pair, live. Two-phase: a batch query for matching vuln IDs (cheap, one request for the
    whole manifest), then one detail fetch per distinct ID actually found (typically far fewer
    than the number of dependencies).

    Returns a dict (possibly empty -- that legitimately means "no vulnerabilities found") on
    success, or None specifically on network/API failure, so callers can tell "OSV says this is
    clean" apart from "couldn't reach OSV" and only fall back to the static table in the latter
    case.
    """
    if not deps:
        return {}
    try:
        queries = [{"version": v, "package": {"name": n, "ecosystem": ecosystem}} for n, v in deps]
        res = requests.post(f"{OSV_API_BASE}/querybatch", json={"queries": queries}, timeout=OSV_TIMEOUT)
        res.raise_for_status()
        results = res.json().get("results", [])
    except Exception as e:
        print(f"⚠️ [SCA-Auditor] OSV.dev batch query failed, falling back to static table: {e}")
        return None

    # Collect every distinct vuln id across the whole manifest, fetch full details once each.
    id_to_dep = {}
    for (name, version), result in zip(deps, results):
        for v in result.get("vulns", []) or []:
            id_to_dep.setdefault(v["id"], []).append((name, version))

    details_by_id = {}
    for vuln_id in id_to_dep:
        try:
            r = requests.get(f"{OSV_API_BASE}/vulns/{vuln_id}", timeout=OSV_TIMEOUT)
            r.raise_for_status()
            details_by_id[vuln_id] = r.json()
        except Exception as e:
            print(f"⚠️ [SCA-Auditor] Could not fetch OSV detail for {vuln_id}: {e}")

    out: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    seen_cve_per_dep: Dict[Tuple[str, str], set] = {}
    for vuln_id, dep_list in id_to_dep.items():
        detail = details_by_id.get(vuln_id)
        if not detail:
            continue
        cve = _osv_cve_id(detail)
        for dep in dep_list:
            # The same CVE is often aliased by multiple independent OSV entries (e.g. a GHSA
            # advisory and a PYSEC entry both pointing at the same CVE) -- without this, each
            # alias produced its own duplicate finding for the same real vulnerability.
            seen = seen_cve_per_dep.setdefault(dep, set())
            if cve in seen:
                continue
            seen.add(cve)
            summary = (detail.get("summary") or detail.get("details") or "Sin resumen disponible.")[:300]
            if is_malicious_advisory(detail):
                out.setdefault(dep, []).append({
                    "cve": cve, "severity": "CRITICAL", "fixed_version": MALICIOUS_FIXED_VERSION, "malicious": True,
                    "desc": ("PAQUETE MALICIOSO CONOCIDO (base OpenSSF Malicious Packages vía OSV): esta versión del paquete es "
                             "código dañino, no una librería con un error. Retírelo, revise si se ejecutó en máquinas de "
                             "desarrollo o en CI (scripts de instalación) y rote las credenciales que esos equipos tenían. "
                             + summary)[:600],
                })
                continue
            out.setdefault(dep, []).append({
                "cve": cve,
                "severity": _osv_severity(detail),
                "fixed_version": _osv_fixed_version(detail, ecosystem, dep[0], dep[1]) or "ver aviso original",
                "desc": summary,
            })
    return out


def _static_fallback_findings(pkg_name: str, version: str, idx: int, file_path: str, manifest: str) -> List[Dict[str, Any]]:
    findings = []
    if pkg_name in KNOWN_VULNERABLE_PACKAGES:
        for target_ver, cve, severity, desc in KNOWN_VULNERABLE_PACKAGES[pkg_name]:
            fixed_version = target_ver.lstrip("<>=")
            findings.append({
                "cve_id": f"SCA-{cve}", "severity": severity, "file": file_path, "line": idx,
                "package": pkg_name, "installed_version": version, "fixed_version": fixed_version,
                "manifest": manifest,
                "description": f"Vulnerable dependency '{pkg_name}' ({version}). {desc} ({cve}). Fixed in {fixed_version}.",
            })
    return findings


def _findings_from_osv(deps_with_lines: Dict[str, Tuple[str, int]], ecosystem: str, manifest: str, file_path: str) -> List[Dict[str, Any]]:
    """deps_with_lines: {package_name: (version, line_number)}"""
    findings = []
    queryable = {name: (version, line) for name, (version, line) in deps_with_lines.items() if version}
    osv_results = query_osv_batch([(n, v) for n, (v, _l) in queryable.items()], ecosystem)

    if osv_results is None:
        # OSV unreachable -- fall back to the static table for every dependency so a network
        # outage degrades coverage instead of eliminating it, and record the probe failure so
        # prior OSV-derived findings are not prematurely reconciled as RESOLVED.
        active_outcome = getattr(_active_outcome_tls, "outcome", None)
        if active_outcome is not None:
            active_outcome.failed(f"osv:{ecosystem}:{manifest}", ConnectionError("OSV.dev unreachable"))
        for name, (version, idx) in deps_with_lines.items():
            findings.extend(_static_fallback_findings(name, version, idx, file_path, manifest))
        return findings

    # One upgrade per package (idea: OSV-Scanner). The first target is the highest fix on the INSTALLED release line; it
    # is then checked against OSV itself, because a fix on one line can still be affected by an advisory with a range on
    # another line (Angular publishes fixes per major version). Measured 2026-11-12 on a real Angular 16 frontend.
    candidates: Dict[str, Tuple[str, bool, int]] = {}
    for name, (version, _idx) in queryable.items():
        vulns = osv_results.get((name, version), [])
        fixes = [v["fixed_version"] for v in vulns if not v.get("malicious")]
        if fixes and not any(v.get("malicious") for v in vulns):
            target, complete = minimal_safe_version(fixes)
            if target:
                candidates[name] = (target, complete, len(fixes))
    verified = verify_upgrade_targets({n: c[0] for n, c in candidates.items()}, ecosystem)

    for name, (version, idx) in queryable.items():
        vulns = osv_results.get((name, version), [])
        upgrade_note = ""
        if any(v.get("malicious") for v in vulns):
            upgrade_note = "Hay un aviso de paquete malicioso para esta versión: subir de versión no basta, hay que retirarla."
        elif name in candidates:
            first, complete, n = candidates[name]
            target, state = verified.get(name, (first, "unverified"))
            if state == "clean":
                if n > 1 or target != first:
                    upgrade_note = (f"Actualice a {target}: corrige los {n} avisos actuales y OSV no reporta avisos para esa versión"
                                    + ("" if complete else " (algún aviso no indica versión corregida: revise el aviso original)"))
            elif state == "still_vulnerable":
                upgrade_note = (f"Actualizar al menos a {target}; esa versión todavía tiene avisos en OSV (revise la última versión "
                                "estable del paquete)")
            elif n > 1:
                upgrade_note = (f"Actualizar al menos a {target} (corrige los {n} avisos actuales; no se pudo comprobar en OSV si esa "
                                "versión tiene otros)")
        for vuln in vulns:
            findings.append({
                "cve_id": f"SCA-{vuln['cve']}", "severity": vuln["severity"], "file": file_path, "line": idx,
                "package": name, "installed_version": version, "fixed_version": vuln["fixed_version"],
                "manifest": manifest, "upgrade_note": upgrade_note, "malicious": bool(vuln.get("malicious")),
                "description": f"Vulnerable dependency '{name}' ({version}). {vuln['desc']} ({vuln['cve']}). Fixed in {vuln['fixed_version']}. Fuente: OSV.dev.",
            })
    return findings


def audit_requirements_txt(file_path: str, content: str) -> List[Dict[str, Any]]:
    """Audits Python requirements.txt file against OSV.dev (live), falling back to the static table if unreachable."""
    deps_with_lines: Dict[str, Tuple[str, int]] = {}
    for idx, line in enumerate(content.splitlines(), 1):
        clean_line = line.strip()
        if not clean_line or clean_line.startswith("#"):
            continue
        match = re.match(r'^([a-zA-Z0-9_-]+)\s*(==)?\s*([0-9][0-9a-zA-Z.]*)?', clean_line)
        if match and match.group(1):
            deps_with_lines[match.group(1).lower()] = (match.group(3) or "", idx)

    return _findings_from_osv(deps_with_lines, "PyPI", "requirements.txt", file_path)


def audit_package_json(file_path: str, content: str) -> List[Dict[str, Any]]:
    """Audits Node.js package.json file against OSV.dev (live), falling back to the static table if unreachable."""
    try:
        data = json.loads(content)
        raw_deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
    except Exception as e:
        print(f"⚠️ [SCA-Auditor] Error parsing {file_path}: {e}")
        return []

    # package.json pins ranges (^5.1.0, ~1.2.3, >=2.0.0), not exact installed versions --
    # without a lockfile, strip the range operator and treat the numeric floor as the version
    # to check (the same approximation the previous static-only version used).
    deps_with_lines: Dict[str, Tuple[str, int]] = {}
    for pkg_name, version in raw_deps.items():
        clean_version = re.sub(r'^[\^~>=<\s]+', '', str(version))
        deps_with_lines[pkg_name.lower()] = (clean_version, 1)

    return _findings_from_osv(deps_with_lines, "npm", "package.json", file_path)


def audit_pom_xml(file_path: str, content: str) -> List[Dict[str, Any]]:
    """
    Audits Java pom.xml Maven manifest against OSV.dev (Maven ecosystem).

    Real bug fixed 2026-08-21, found live while writing a plain-language report a non-technical
    reader would actually trust: most real Spring Boot dependencies declare NO explicit
    <version> tag at all -- the version is inherited from the <parent> BOM
    (spring-boot-starter-parent), which is the normal, idiomatic way to write a Spring Boot
    pom.xml. The old code silently substituted a fake placeholder ("1.0.0") for any such
    dependency, meaning every OSV query for the *vast majority* of dependencies in a typical
    Spring Boot project was checking a version number that was never actually installed --
    confirmed live against a real project where a genuine parent version of 2.3.1.RELEASE was
    being reported to the user as installed version "1.0.0". This didn't make the underlying
    findings false (a real, very old parent version like 2.3.1.RELEASE is often *more* exposed
    than a fabricated 1.0.0 would suggest), but reporting the wrong version number as fact to a
    reader is exactly the kind of fabrication this project's own rules exist to catch.
    Now resolves the real parent version and uses it for any dependency in the same Maven groupId
    family as the parent (the common case: Spring-managed artifacts share the parent's version via
    its BOM) -- and for anything genuinely unresolvable (a dependency with no version, not in the
    parent's own groupId family, so no real way to know what's actually installed), skips it
    entirely rather than guess. A skipped dependency is invisible to this scan, not silently
    misrepresented -- an honest gap, not a wrong number presented as real.
    """
    deps_with_lines: Dict[str, Tuple[str, int]] = {}

    parent_match = re.search(
        r'<parent>[\s\S]*?<groupId>(.*?)</groupId>[\s\S]*?<version>(.*?)</version>[\s\S]*?</parent>',
        content
    )
    parent_group = parent_match.group(1).strip() if parent_match else None
    parent_version = parent_match.group(2).strip() if parent_match else None

    # Simple regex XML parsing for <dependency> blocks
    artifacts = re.findall(r'<dependency>[\s\S]*?<groupId>(.*?)</groupId>[\s\S]*?<artifactId>(.*?)</artifactId>[\s\S]*?(?:<version>(.*?)</version>)?[\s\S]*?</dependency>', content)
    for idx, (group, artifact, version) in enumerate(artifacts, 1):
        group = group.strip()
        pkg_name = f"{group}:{artifact.strip()}".lower()
        if version and version.strip():
            clean_version = version.strip()
        elif parent_group and (group == parent_group or group.startswith(parent_group.rsplit(".", 1)[0])):
            # Version-managed by the parent BOM -- the parent's own version is a real, honest
            # best-effort answer here (this is exactly how Maven itself resolves it for the vast
            # majority of Spring-family artifacts), not a guess pulled from nowhere.
            clean_version = parent_version
        else:
            continue  # genuinely unknown -- skip rather than fabricate a version
        deps_with_lines[pkg_name] = (clean_version, idx)

    return _findings_from_osv(deps_with_lines, "Maven", "pom.xml", file_path)


def audit_go_mod(file_path: str, content: str) -> List[Dict[str, Any]]:
    """Audits Go go.mod manifest against OSV.dev (Go ecosystem)."""
    deps_with_lines: Dict[str, Tuple[str, int]] = {}
    for idx, line in enumerate(content.splitlines(), 1):
        clean_line = line.strip()
        if clean_line.startswith("require") or (not clean_line.startswith("//") and len(clean_line.split()) >= 2):
            parts = clean_line.replace("require", "").strip().split()
            if len(parts) >= 2 and "/" in parts[0]:
                pkg_name = parts[0].strip()
                version = parts[1].strip().lstrip("v")
                deps_with_lines[pkg_name.lower()] = (version, idx)

    return _findings_from_osv(deps_with_lines, "Go", "go.mod", file_path)


def audit_composer_json(file_path: str, content: str) -> List[Dict[str, Any]]:
    """Audits PHP composer.json manifest against OSV.dev (Packagist ecosystem)."""
    try:
        data = json.loads(content)
        raw_deps = {**data.get("require", {}), **data.get("require-dev", {})}
    except Exception:
        return []

    deps_with_lines: Dict[str, Tuple[str, int]] = {}
    for pkg_name, version in raw_deps.items():
        if pkg_name.lower() == "php" or "/" not in pkg_name:
            continue
        clean_version = re.sub(r'^[v\^~>=<\s]+', '', str(version))
        deps_with_lines[pkg_name.lower()] = (clean_version, 1)

    return _findings_from_osv(deps_with_lines, "Packagist", "composer.json", file_path)


def audit_pubspec_lock(file_path: str, content: str) -> List[Dict[str, Any]]:
    """Audits Flutter/Dart pubspec.lock manifest against OSV.dev (Pub ecosystem)."""
    deps_with_lines: Dict[str, Tuple[str, int]] = {}
    in_packages = False
    cur_pkg = ""
    cur_line = 1
    for idx, raw in enumerate(content.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith((" ", "\t")):
            in_packages = raw.strip() == "packages:"
            cur_pkg = ""
            continue
        if not in_packages:
            continue
        pkg_m = re.match(r"^  ([A-Za-z0-9_.-]+):\s*(?:#.*)?$", raw)
        if pkg_m:
            cur_pkg = pkg_m.group(1)
            cur_line = idx
            continue
        if cur_pkg:
            ver_m = re.match(r'^    version:\s*["\']?([0-9][^"\'\s#]*)["\']?', raw)
            if ver_m:
                deps_with_lines[cur_pkg] = (ver_m.group(1), cur_line)
                cur_pkg = ""
    return _findings_from_osv(deps_with_lines, "Pub", "pubspec.lock", file_path)


_GRADLE_DEP_RE = re.compile(
    r"""\b(?:[a-zA-Z]*[Ii]mplementation|[a-zA-Z]*[Aa]pi|compileOnly|runtimeOnly|kapt|ksp)\s*\(?\s*["']([A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+):([^"'\s:$){}]+)["']"""
)


def audit_gradle_dependencies(file_path: str, content: str) -> List[Dict[str, Any]]:
    """Audits Android/JVM build.gradle or build.gradle.kts coordinates against OSV.dev (Maven ecosystem)."""
    deps_with_lines: Dict[str, Tuple[str, int]] = {}
    for idx, line in enumerate(content.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        for m in _GRADLE_DEP_RE.finditer(stripped):
            coord = m.group(1).lower()
            ver = m.group(2).strip()
            if ver and "$" not in ver and "{" not in ver:
                deps_with_lines[coord] = (ver, idx)
    manifest_name = os.path.basename(file_path) or "build.gradle"
    return _findings_from_osv(deps_with_lines, "Maven", manifest_name, file_path)


def audit_podfile_lock(file_path: str, content: str) -> List[Dict[str, Any]]:
    """Audits iOS CocoaPods Podfile.lock manifest against OSV.dev (CocoaPods ecosystem)."""
    deps_with_lines: Dict[str, Tuple[str, int]] = {}
    in_pods = False
    for idx, raw in enumerate(content.splitlines(), 1):
        if not raw.strip():
            continue
        if not raw.startswith((" ", "\t")):
            in_pods = raw.strip() == "PODS:"
            continue
        if not in_pods:
            continue
        pod_m = re.match(r"^  -\s+([A-Za-z0-9_.+/-]+)\s*\(([^)\s~>=<]+)\)", raw)
        if pod_m:
            pod_name = pod_m.group(1).split("/", 1)[0]
            ver = pod_m.group(2).strip()
            if pod_name and ver and pod_name not in deps_with_lines:
                deps_with_lines[pod_name] = (ver, idx)
    return _findings_from_osv(deps_with_lines, "CocoaPods", "Podfile.lock", file_path)


_ONE_LEVEL_DOWN = {"CRITICAL": "HIGH", "HIGH": "MEDIUM", "MEDIUM": "LOW"}


def _apply_unreachable_downgrade(cur, dedup, vuln_id, raw_severity: str) -> None:
    """Effective severity one level below the CVSS-derived one when no import/require of the
    vulnerable package exists in the code (2026-10-01, un colaborador's comparative audit noted 17
    UNREACHABLE findings still reported High/Medium). Deliberately modest: import matching is not
    call-graph analysis, a package can still run as a build tool / plugin / via config, so it is
    lowered ONE level and labelled DOWNGRADED (raw `severity` is never touched, the description keeps
    the 'no import found' note). Never overrides a human decision (ANALYST_OVERRIDDEN), never
    touches an existing AI/analyst verdict that already assigned a lower-or-equal level."""
    lower = _ONE_LEVEL_DOWN.get(str(raw_severity or "").upper())
    if not lower:
        return
    cur.execute("SELECT risk_verdict, real_severity, detected_at FROM vulnerability_log WHERE id = %s", (vuln_id,))
    row = cur.fetchone()
    if not row:
        return
    verdict, current_real, detected_at = (row[0], row[1], row[2]) if not isinstance(row, dict) else (row["risk_verdict"], row["real_severity"], row["detected_at"])
    if verdict == "ANALYST_OVERRIDDEN" or current_real:
        return
    cur.execute(
        "UPDATE vulnerability_log SET real_severity = %s, risk_verdict = 'DOWNGRADED', sla_due_date = %s WHERE id = %s",
        (lower, detected_at + dedup.get_sla_delta(lower) if detected_at else None, vuln_id),
    )


def check_reachability(target_dir: str, package: str, manifest: str) -> str:
    """
    Real (if simplified) reachability check: is this dependency actually imported anywhere in
    the source tree, or only declared in the manifest? A package can be listed in
    requirements.txt/package.json but never actually imported (leftover from a refactor,
    installed for a script that was since removed, a transitive dependency someone pinned
    directly) -- in that case, the vulnerable code path can never execute here regardless of
    the CVE's severity.

    This is import-statement matching, not true call-graph/taint analysis into the specific
    vulnerable function (which would need per-CVE "this exact symbol is unsafe" metadata that
    isn't reliably available across ecosystems) -- a real, honest, coarser signal: "is this
    package's code reachable at all" rather than "is the specific vulnerable line reachable".
    Returns 'REACHABLE' or 'UNREACHABLE'.
    """
    if manifest == "requirements.txt":
        # Python import names sometimes differ from the PyPI package name (e.g. package
        # "pyyaml" imports as "yaml") -- match on the package name itself, which covers the
        # common case where they're identical or the import uses a prefix of the package name.
        patterns = [
            re.compile(rf'^\s*import\s+{re.escape(package)}\b', re.MULTILINE),
            re.compile(rf'^\s*from\s+{re.escape(package)}\b', re.MULTILINE),
        ]
        extensions = (".py",)
    elif manifest == "package.json":
        patterns = [
            re.compile(rf'require\(["\']({re.escape(package)})(/[^"\']*)?["\']\)'),
            re.compile(rf'from\s+["\']({re.escape(package)})(/[^"\']*)?["\']'),
            re.compile(rf'import\s+["\']({re.escape(package)})(/[^"\']*)?["\']'),
        ]
        extensions = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
    elif manifest == "pubspec.lock":
        patterns = [
            re.compile(rf"""import\s+['"]package:{re.escape(package)}(?:/|['"])"""),
            re.compile(rf"""export\s+['"]package:{re.escape(package)}(?:/|['"])"""),
        ]
        extensions = (".dart",)
    else:
        return "REACHABLE"  # unknown manifest type -- don't claim unreachable without real evidence

    for root, _, files in os.walk(target_dir):
        if any(ignored in root for ignored in [".git", "node_modules", "__pycache__", ".venv", "data/remediation", "data/sonar_scans", ".agents", ".mvn", "/target/", "\\target\\"]):
            continue
        for file in files:
            if not file.endswith(extensions):
                continue
            try:
                with open(os.path.join(root, file), "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                if any(p.search(content) for p in patterns):
                    return "REACHABLE"
            except Exception:
                continue
    return "UNREACHABLE"


def run_sca_audit(target_dir: str = "/app", asset_id: str = None) -> List[Dict[str, Any]]:
    """Scans target directory for package manifests and audits open-source dependencies."""
    all_findings = []
    outcome = ScanOutcome("sca-native", target_dir)
    _active_outcome_tls.outcome = outcome
    try:
        for root, _, files in os.walk(target_dir):
            if any(ignored in root for ignored in [".git", "node_modules", "__pycache__", ".venv", "data/remediation", "data/sonar_scans", ".agents", ".mvn", "/target/", "\\target\\"]):
                continue
            for file in files:
                full_path = os.path.join(root, file)
                try:
                    with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()

                    if file == "requirements.txt":
                        all_findings.extend(audit_requirements_txt(full_path, content))
                    elif file == "package.json":
                        all_findings.extend(audit_package_json(full_path, content))
                    elif file == "pom.xml":
                        all_findings.extend(audit_pom_xml(full_path, content))
                    elif file == "go.mod":
                        all_findings.extend(audit_go_mod(full_path, content))
                    elif file == "composer.json":
                        all_findings.extend(audit_composer_json(full_path, content))
                    elif file == "pubspec.lock":
                        all_findings.extend(audit_pubspec_lock(full_path, content))
                    elif file in ("build.gradle", "build.gradle.kts"):
                        all_findings.extend(audit_gradle_dependencies(full_path, content))
                    elif file == "Podfile.lock":
                        all_findings.extend(audit_podfile_lock(full_path, content))
                except Exception as e:
                    print(f"⚠️ [SCA-Auditor] Could not read {full_path}: {e}")
                    outcome.failed(f"read:{full_path}", e)
    finally:
        _active_outcome_tls.outcome = None

    # Persist findings to database. Same fixes as auditor_master_vulnerabilities.py: file
    # location stored in url_path, and deduplication_engine.log_finding_deduplicated() replaces
    # the old no-op "ON CONFLICT DO NOTHING" -- also merges cross-tool (e.g. the same real CVE
    # independently flagged by Nuclei/sast-native on this asset collapses into one ticket).
    # Description embeds package/installed/fixed_version/manifest in a parseable form so a real
    # "bump to fixed_version in manifest" patch can be generated later without re-deriving this
    # from KNOWN_VULNERABLE_PACKAGES/OSV again.
    try:
        from core import deduplication_engine
        active_fingerprints = set()
        with db_manager.get_db_cursor() as cur:
            for item in all_findings:
                rel_path = os.path.relpath(item["file"], target_dir) if item.get("file") else "unknown"
                location = f"{rel_path}:{item.get('line', 0)}"

                # Reachability: is the package actually imported anywhere, or only declared in
                # the manifest? See check_reachability()'s own docstring for exactly what this
                # does and doesn't prove -- import-based, not per-CVE call-graph analysis.
                reachability = check_reachability(target_dir, item["package"], item["manifest"])
                reachability_note = (
                    "⚠️ **No se encontró ningún `import`/`require` de este paquete en el código -- "
                    "puede ser una dependencia sin uso real.**\n\n"
                    if reachability == "UNREACHABLE" else ""
                )
                description = (
                    f"{reachability_note}"
                    f"**Archivo:** `{rel_path}`\n"
                    f"**Paquete:** {item['package']}\n"
                    f"**Versión instalada:** {item['installed_version']}\n"
                    f"**Versión segura:** {item['fixed_version']}\n"
                    + (f"**Actualización recomendada:** {item['upgrade_note']}\n" if item.get("upgrade_note") else "")
                    + f"**Manifiesto:** {item['manifest']}\n"
                    f"**Alcanzabilidad:** {reachability}\n"
                    f"{item['description']}"
                )

                active_fingerprints.add(deduplication_engine.calculate_fingerprint(asset_id, item["cve_id"], location))
                _action, _vuln_id = deduplication_engine.log_finding_deduplicated(
                    cur, asset_id, item["cve_id"], item["severity"], description,
                    "sca-native", url_path=location, open_status="OPEN",
                    reachability_status=reachability, preserve_status=True
                )
                # A malicious package does its damage at install time (install scripts), imported or not: never downgraded.
                if reachability == "UNREACHABLE" and _vuln_id and _action != "suppressed" and not item.get("malicious"):
                    _apply_unreachable_downgrade(cur, deduplication_engine, _vuln_id, item["severity"])

            if asset_id is not None:
                resolved_count = deduplication_engine.reconcile_resolved_findings(
                    cur, asset_id, "sca-native", active_fingerprints, outcome=outcome
                )
                if resolved_count:
                    print(f"✅ [SCA-Auditor] Reconciled {resolved_count} stale sca-native finding(s) as RESOLVED for asset {asset_id}.")
    except Exception as db_err:
        print(f"⚠️ [SCA-Auditor] Could not log findings to DB: {db_err}")

    return all_findings
