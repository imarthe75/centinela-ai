"""
Centinela Native IaC Auditor for Kubernetes (.yaml) & Terraform (.tf)
Evaluates infrastructure manifests against security hardening standards.
"""
import os
import re
from typing import List, Dict, Any

import yaml

from core import db_manager
from core.deduplication_engine import log_finding_deduplicated

_K8S_WORKLOAD_KINDS = {"Deployment", "StatefulSet"}
_COMPOSE_SKIP_PROFILES = {"test", "tools", "dev", "screenshots", "mobile-mast"}

def audit_kubernetes_yaml(file_path: str, content: str) -> List[Dict[str, Any]]:
    """Audits Kubernetes deployment/pod YAML files for security misconfigurations."""
    if not re.search(r"(?m)^\s*(?:apiVersion|kind)\s*:", content or ""):
        return []
    findings = []
    lines = content.splitlines()

    rules = [
        (r'privileged:\s*true', "K8S-PRIVILEGED-CONTAINER", "CRITICAL", "Kubernetes container is configured with privileged: true (root host access)."),
        (r'hostPath:', "K8S-HOSTPATH-MOUNT", "HIGH", "Kubernetes pod uses insecure hostPath volume mount."),
        (r'readOnlyRootFilesystem:\s*false', "K8S-WRITABLE-ROOT-FS", "MEDIUM", "Container root filesystem is writable. Should be readOnlyRootFilesystem: true."),
        (r'automountServiceAccountToken:\s*true', "K8S-AUTOMOUNT-TOKEN", "MEDIUM", "Pod automatically mounts ServiceAccount token (credential exposure risk)."),
        (r'allowPrivilegeEscalation:\s*true', "K8S-PRIVILEGE-ESCALATION", "HIGH", "Container allows privilege escalation (allowPrivilegeEscalation: true)."),
        (r'runAsNonRoot:\s*false|runAsUser:\s*0', "K8S-RUN-AS-ROOT", "HIGH", "Container explicitly allowed to run as root user.")
    ]

    for idx, line in enumerate(lines, 1):
        for pattern, rule_id, severity, desc in rules:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append({
                    "cve_id": rule_id,
                    "severity": severity,
                    "file": file_path,
                    "line": idx,
                    "description": f"{desc} Line {idx}: {line.strip()}"
                })

    # Reliability checks for Deployment / StatefulSet workloads
    try:
        docs = [d for d in yaml.safe_load_all(content) if isinstance(d, dict)]
    except yaml.YAMLError:
        docs = []
    kind_line = next((i for i, l in enumerate(lines, 1) if re.match(r"^\s*kind:\s*(Deployment|StatefulSet)\b", l)), 1)
    for doc in docs:
        if doc.get("kind") not in _K8S_WORKLOAD_KINDS:
            continue
        containers = ((doc.get("spec") or {}).get("template", {}).get("spec", {}) or {}).get("containers") or []
        if not isinstance(containers, list) or not containers:
            continue
        if not any(isinstance(c, dict) and c.get("readinessProbe") for c in containers):
            findings.append({
                "cve_id": "K8S-NO-READINESS-PROBE",
                "severity": "MEDIUM",
                "file": file_path,
                "line": kind_line,
                "description": f"{doc.get('kind')} sin `readinessProbe`: el tráfico puede llegar a contenedores aún no listos durante despliegues o reinicios.",
            })
        if not any(isinstance(c, dict) and c.get("livenessProbe") for c in containers):
            findings.append({
                "cve_id": "K8S-NO-LIVENESS-PROBE",
                "severity": "LOW",
                "file": file_path,
                "line": kind_line,
                "description": f"{doc.get('kind')} sin `livenessProbe`: Kubernetes no detectará procesos bloqueados para reiniciarlos.",
            })
        if not any(isinstance(c, dict) and isinstance(c.get("resources"), dict) and c["resources"].get("limits") for c in containers):
            findings.append({
                "cve_id": "K8S-NO-RESOURCE-LIMITS",
                "severity": "MEDIUM",
                "file": file_path,
                "line": kind_line,
                "description": f"{doc.get('kind')} sin `resources.limits`: riesgo de consumo no acotado de CPU/memoria y evicción de nodos vecinos.",
            })

    return findings


def audit_compose_reliability(file_path: str, content: str) -> List[Dict[str, Any]]:
    """Audits docker-compose YAML files for operational reliability (healthcheck & memory limits)."""
    try:
        doc = yaml.safe_load(content)
    except yaml.YAMLError:
        return []
    if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict):
        return []
    missing_health: List[str] = []
    missing_mem: List[str] = []
    for svc_name, svc in doc["services"].items():
        if not isinstance(svc, dict) or not (svc.get("image") or svc.get("build")):
            continue
        profiles = {str(p).lower() for p in (svc.get("profiles") or [])}
        if profiles & _COMPOSE_SKIP_PROFILES:
            continue
        entry = svc.get("entrypoint")
        if entry == ["true"] or entry == "true" or svc.get("restart") == "no":
            continue
        if not svc.get("healthcheck"):
            missing_health.append(str(svc_name))
        limits = ((svc.get("deploy") or {}).get("resources") or {}).get("limits") or {}
        if not (svc.get("mem_limit") or (isinstance(limits, dict) and limits.get("memory"))):
            missing_mem.append(str(svc_name))
    out: List[Dict[str, Any]] = []
    if missing_health:
        out.append({
            "cve_id": "IAC-COMPOSE-NO-HEALTHCHECK",
            "severity": "LOW",
            "file": file_path,
            "line": 1,
            "description": f"Servicio(s) Compose sin `healthcheck` ({', '.join(missing_health[:10])}): `depends_on` y reinicios no detectan degradación real.",
        })
    if missing_mem:
        out.append({
            "cve_id": "IAC-COMPOSE-NO-MEMORY-LIMIT",
            "severity": "LOW",
            "file": file_path,
            "line": 1,
            "description": f"Servicio(s) Compose sin límite de memoria (`mem_limit` o `deploy.resources.limits.memory`: {', '.join(missing_mem[:10])}).",
        })
    return out

def audit_terraform_tf(file_path: str, content: str) -> List[Dict[str, Any]]:
    """Audits Terraform .tf files for cloud security risks."""
    findings = []
    lines = content.splitlines()

    rules = [
        (r'cidr_blocks\s*=\s*\[\s*["\']0\.0\.0\.0/0["\']\s*\]', "TF-OPEN-SECURITY-GROUP", "HIGH", "Terraform Security Group opens port access to 0.0.0.0/0 (world accessible)."),
        (r'acl\s*=\s*["\']public-read["\']|acl\s*=\s*["\']public-read-write["\']', "TF-PUBLIC-S3-BUCKET", "CRITICAL", "Terraform S3 bucket is configured with public-read/write ACL."),
        (r'ingress\s*\{[^}]*port\s*=\s*(22|3389|5432|3306)[^}]*0\.0\.0\.0/0', "TF-ADMIN-PORT-WORLD-OPEN", "CRITICAL", "Terraform opens administrative port (22/3389/5432/3306) to 0.0.0.0/0.")
    ]

    for idx, line in enumerate(lines, 1):
        for pattern, rule_id, severity, desc in rules:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append({
                    "cve_id": rule_id,
                    "severity": severity,
                    "file": file_path,
                    "line": idx,
                    "description": f"{desc} Line {idx}: {line.strip()}"
                })

    # Reliability checks for Deployment / StatefulSet workloads
    try:
        docs = [d for d in yaml.safe_load_all(content) if isinstance(d, dict)]
    except yaml.YAMLError:
        docs = []
    kind_line = next((i for i, l in enumerate(lines, 1) if re.match(r"^\s*kind:\s*(Deployment|StatefulSet)\b", l)), 1)
    for doc in docs:
        if doc.get("kind") not in _K8S_WORKLOAD_KINDS:
            continue
        containers = ((doc.get("spec") or {}).get("template", {}).get("spec", {}) or {}).get("containers") or []
        if not isinstance(containers, list) or not containers:
            continue
        if not any(isinstance(c, dict) and c.get("readinessProbe") for c in containers):
            findings.append({
                "cve_id": "K8S-NO-READINESS-PROBE",
                "severity": "MEDIUM",
                "file": file_path,
                "line": kind_line,
                "description": f"{doc.get('kind')} sin `readinessProbe`: el tráfico puede llegar a contenedores aún no listos durante despliegues o reinicios.",
            })
        if not any(isinstance(c, dict) and c.get("livenessProbe") for c in containers):
            findings.append({
                "cve_id": "K8S-NO-LIVENESS-PROBE",
                "severity": "LOW",
                "file": file_path,
                "line": kind_line,
                "description": f"{doc.get('kind')} sin `livenessProbe`: Kubernetes no detectará procesos bloqueados para reiniciarlos.",
            })
        if not any(isinstance(c, dict) and isinstance(c.get("resources"), dict) and c["resources"].get("limits") for c in containers):
            findings.append({
                "cve_id": "K8S-NO-RESOURCE-LIMITS",
                "severity": "MEDIUM",
                "file": file_path,
                "line": kind_line,
                "description": f"{doc.get('kind')} sin `resources.limits`: riesgo de consumo no acotado de CPU/memoria y evicción de nodos vecinos.",
            })

    return findings


def audit_compose_reliability(file_path: str, content: str) -> List[Dict[str, Any]]:
    """Audits docker-compose YAML files for operational reliability (healthcheck & memory limits)."""
    try:
        doc = yaml.safe_load(content)
    except yaml.YAMLError:
        return []
    if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict):
        return []
    missing_health: List[str] = []
    missing_mem: List[str] = []
    for svc_name, svc in doc["services"].items():
        if not isinstance(svc, dict) or not (svc.get("image") or svc.get("build")):
            continue
        profiles = {str(p).lower() for p in (svc.get("profiles") or [])}
        if profiles & _COMPOSE_SKIP_PROFILES:
            continue
        entry = svc.get("entrypoint")
        if entry == ["true"] or entry == "true" or svc.get("restart") == "no":
            continue
        if not svc.get("healthcheck"):
            missing_health.append(str(svc_name))
        limits = ((svc.get("deploy") or {}).get("resources") or {}).get("limits") or {}
        if not (svc.get("mem_limit") or (isinstance(limits, dict) and limits.get("memory"))):
            missing_mem.append(str(svc_name))
    out: List[Dict[str, Any]] = []
    if missing_health:
        out.append({
            "cve_id": "IAC-COMPOSE-NO-HEALTHCHECK",
            "severity": "LOW",
            "file": file_path,
            "line": 1,
            "description": f"Servicio(s) Compose sin `healthcheck` ({', '.join(missing_health[:10])}): `depends_on` y reinicios no detectan degradación real.",
        })
    if missing_mem:
        out.append({
            "cve_id": "IAC-COMPOSE-NO-MEMORY-LIMIT",
            "severity": "LOW",
            "file": file_path,
            "line": 1,
            "description": f"Servicio(s) Compose sin límite de memoria (`mem_limit` o `deploy.resources.limits.memory`: {', '.join(missing_mem[:10])}).",
        })
    return out

def run_iac_scan(target_dir: str = "/app", asset_id: str = None) -> List[Dict[str, Any]]:
    """Scans target directory for Kubernetes YAML and Terraform files, persisting findings to the DB."""
    findings = []
    for root, _, files in os.walk(target_dir):
        if any(ignored in root for ignored in [".git", "node_modules", "__pycache__", ".venv", "data/remediation", "data/sonar_scans", "everything-claude-code", ".agents", ".mvn", "/target/", "\\target\\"]):
            continue
        for file in files:
            full_path = os.path.join(root, file)
            try:
                with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                if file.endswith((".yaml", ".yml")) and ("apiVersion:" in content or "kind:" in content):
                    findings.extend(audit_kubernetes_yaml(full_path, content))
                elif re.match(r"^(?:docker-)?compose.*\.ya?ml$", file):
                    findings.extend(audit_compose_reliability(full_path, content))
                elif file.endswith(".tf"):
                    findings.extend(audit_terraform_tf(full_path, content))
            except Exception:
                continue

    try:
        with db_manager.get_db_cursor() as cur:
            for item in findings:
                rel_path = os.path.relpath(item["file"], target_dir)
                log_finding_deduplicated(
                    cur, asset_id, item["cve_id"], item["severity"],
                    f"{rel_path}:{item['line']} - {item['description']}",
                    "iac-native", url_path=f"{rel_path}:{item['line']}", preserve_status=True
                )
    except Exception as e:
        print(f"⚠️ [IaC-Auditor] Error logging to DB: {e}")

    return findings
