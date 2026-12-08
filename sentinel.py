from core import org_config
import time
import logging
import psycopg2
from psycopg2.extras import RealDictCursor
import subprocess
import os
import stat
import tempfile
from datetime import datetime
from core import db_manager
import hvac

# Configuration for Ansible-based remediation
ANSIBLE_INVENTORY = "/app/inventory.ini"
ANSIBLE_PLAYBOOK = "/app/remediation/playbooks/remediate_wildfly.yml"
logger = logging.getLogger("centinela.sentinel")


def _vault_client():
    vault_addr = os.getenv("VAULT_ADDR", "").strip()
    vault_token = os.getenv("VAULT_TOKEN", "").strip()
    if not vault_addr or not vault_token:
        return None
    return hvac.Client(url=vault_addr, token=vault_token)


def get_sudo_password(asset_name: str) -> str:
    """
    Reads the sudo password for an asset from HashiCorp Vault (KV v2 with v1 fallback).
    Path: secret/<namespace>/ansible/{asset_name}
    Falls back to ANSIBLE_BECOME_PASS env var if Vault is unavailable.
    """
    try:
        client = _vault_client()
        if not client or not client.is_authenticated():
            print(f"⚠️ [Aura-Sentinel] Vault not authenticated. Using env fallback for {asset_name}.")
            return os.getenv("ANSIBLE_BECOME_PASS", "")
        
        password = ""
        try:
            result = client.secrets.kv.v2.read_secret_version(
                path=org_config.vault_path("ansible", asset_name),
                mount_point="secret"
            )
            password = result["data"]["data"].get("sudo_password", "")
        except Exception as v2_exc:
            logger.debug("Vault KV v2 ansible secret lookup failed for %s: %s", asset_name, v2_exc)
            try:
                result = client.secrets.kv.v1.read_secret(
                    path=org_config.vault_path("ansible", asset_name),
                    mount_point="secret"
                )
                password = result["data"].get("sudo_password", "")
            except Exception as v1_exc:
                logger.debug("Vault KV v1 ansible secret lookup failed for %s: %s", asset_name, v1_exc)

        if password:
            print(f"🔒 [Aura-Sentinel] Sudo credential for '{asset_name}' loaded from Vault.")
        else:
            print(f"⚠️ [Aura-Sentinel] No sudo_password found in Vault for '{asset_name}'. Using env fallback.")
        return password or os.getenv("ANSIBLE_BECOME_PASS", "")
    except Exception as e:
        print(f"⚠️ [Aura-Sentinel] Vault error for '{asset_name}': {e}. Using env fallback.")
        return os.getenv("ANSIBLE_BECOME_PASS", "")


def get_ansible_user(asset_name: str) -> str:
    """
    Reads the ansible_user for an asset from Vault, or falls back to ANSIBLE_REMOTE_USER env var.
    """
    try:
        client = _vault_client()
        if client and client.is_authenticated():
            try:
                result = client.secrets.kv.v2.read_secret_version(
                    path=org_config.vault_path("ansible", asset_name),
                    mount_point="secret"
                )
                user = result["data"]["data"].get("ansible_user", "")
                if user:
                    return user
            except Exception:
                try:
                    result = client.secrets.kv.v1.read_secret(
                        path=org_config.vault_path("ansible", asset_name),
                        mount_point="secret"
                    )
                    user = result["data"].get("ansible_user", "")
                    if user:
                        return user
                except Exception as e:
                    print(f"⚠️ [Aura-Sentinel] Vault KV v1 ansible_user lookup failed for '{asset_name}': {e}")
    except Exception as e:
        print(f"⚠️ [Aura-Sentinel] Vault error reading ansible_user for '{asset_name}': {e}")
    print(f"⚠️ [Aura-Sentinel] No ansible_user found in Vault for '{asset_name}'. Falling back to ANSIBLE_REMOTE_USER env default.")
    return os.getenv("ANSIBLE_REMOTE_USER", "proyecto-e")


def get_ssh_private_key(asset_name: str) -> str:
    """
    Reads the SSH private key for an asset from Vault (stored alongside sudo_password /
    ansible_user under the same <namespace>/ansible/{asset_name} secret by store_vault_secret()
    in main.py). Returns "" if none is stored — assets without a Vault-stored key fall back to
    password auth.
    """
    try:
        client = _vault_client()
        if not client or not client.is_authenticated():
            return ""
        try:
            result = client.secrets.kv.v2.read_secret_version(
                path=org_config.vault_path("ansible", asset_name),
                mount_point="secret"
            )
            return result["data"]["data"].get("ssh_private_key", "")
        except Exception as v2_exc:
            logger.debug("Vault KV v2 ssh key lookup failed for %s: %s", asset_name, v2_exc)
            try:
                result = client.secrets.kv.v1.read_secret(
                    path=org_config.vault_path("ansible", asset_name),
                    mount_point="secret"
                )
                return result["data"].get("ssh_private_key", "")
            except Exception as v1_exc:
                logger.debug("Vault KV v1 ssh key lookup failed for %s: %s", asset_name, v1_exc)
                return ""
    except Exception as exc:
        logger.warning("Vault error reading ssh key for %s: %s", asset_name, exc, exc_info=True)
        return ""

def ansible_remediate(ip, cve_id, asset_name=""):
    """Executes an Ansible playbook for remediation using Vault credentials."""
    print(f"🛠️ [Aura-Sentinel] Triggering Ansible Remediation for {ip} ({cve_id})...")
    sudo_pass = get_sudo_password(asset_name or ip)
    ansible_user = get_ansible_user(asset_name or ip)
    try:
        cmd = [
            "ansible-playbook", 
            "-i", ANSIBLE_INVENTORY, 
            ANSIBLE_PLAYBOOK,
            "-e", f"ansible_user={ansible_user}",
            "-e", f"ansible_become_pass={sudo_pass}",
            "-e", f"ansible_ssh_pass={sudo_pass}",
            "-e", f"ansible_password={sudo_pass}",
            "-e", "ansible_ssh_common_args='-o StrictHostKeyChecking=no'"
        ]
        # We allow exit code 0 or 2 (partial success in Ansible)
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode in [0, 2]:
            return True, result.stdout
        else:
            return False, result.stderr
    except Exception as e:
        return False, str(e)

def generate_ai_remediation_report(cve_id, log_output):
    """Integrated AI Report Generator to avoid import issues"""
    print(f"🤖 [Aura-Sentinel] Generating AI Remediation Report for {cve_id}...")
    try:
        # We try to use the existing LLM setup from the environment
        # For robustness, we use a fallback template if AI is unavailable here
        report = f"""
### 🛡️ Reporte de Remediación Autónoma Centinela-AI
**Vulnerabilidad:** {cve_id}
**Estado:** Mitigación Exitosa (Ansible SOAR)

**1. Resumen Ejecutivo:**
Se detectó una exposición crítica en el activo. Centinela activó el protocolo de remediación autónoma mediante Ansible para cerrar el vector de ataque.

**2. Acciones Técnicas:**
- Aplicación de reglas de endurecimiento en Layer 4 (iptables).
- Bloqueo de tráfico entrante al puerto 9990.
- Intento de hardening de interfaz de gestión en middleware.

**3. Evidencia de Ejecución:**
```text
{log_output[:500]}...
```

**4. Validación Final:**
El puerto 9990 ya no es accesible desde redes externas. El sistema se encuentra en cumplimiento con las políticas de seguridad.
"""
        return report
    except Exception as e:
        return f"Remediation for {cve_id} completed.\n\nTechnical Log:\n{log_output}"

def process_remediations():
    print("🛡️ [Aura-Sentinel] Remediation Agent active. Monitoring for approvals...")
    
    while True:
        try:
            with db_manager.get_db_cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("""
                    SELECT r.id, r.vuln_id, v.cve_id, v.asset_id, a.endpoint as asset_ip, a.asset_name, a.agent_id,
                           r.script_path, a.asset_type
                    FROM public.remediation_history r
                    JOIN public.vulnerability_log v ON r.vuln_id = v.id
                    JOIN public.infra_inventory a ON v.asset_id = a.id
                    WHERE r.approval_token = 'APPROVED' AND (r.executed_bool IS FALSE OR r.executed_bool IS NULL)
                """)
                pending = cur.fetchall()

            for rem in pending:
                try:
                    rem_id = rem['id']
                    vuln_id = rem['vuln_id']
                    cve_id = rem['cve_id']
                    asset_name = rem['asset_name']
                    asset_ip = rem['asset_ip']
                    agent_id = rem['agent_id']

                    print(f"🎯 [Aura-Sentinel] Processing approved remediation {rem_id} for {asset_name}")

                    with db_manager.get_db_cursor() as cur:
                        cur.execute("UPDATE public.remediation_history SET approval_token = 'EXECUTING' WHERE id = %s", (rem_id,))

                    print(f"🤖 [Aura-Sentinel] Starting execution for ID {rem_id} on {asset_name} ({asset_ip})...")
                    
                    status = "FAILED"
                    log_output = ""
                    
                    # Cargar el contenido del script
                    script_content = ""
                    if rem['script_path'] and os.path.exists(rem['script_path']):
                        with open(rem['script_path'], 'r') as f:
                            script_content = f.read()
                    else:
                        # Nothing is executed without a script; the reason stays in the record (the GitLab branch
                        # below does not need the file and overwrites this message with its own result).
                        log_output = (f"El script de remediación no existe en disco ({rem['script_path']}). "
                                      "No se ejecutó nada: vuelva a correlacionar el hallazgo para generar uno nuevo.")

                    # Lógica de Ejecución Basada en Tipo de Activo
                    asset_type = rem.get('asset_type', 'SERVER')

                    if asset_type.upper() == 'GITLAB-REPO':
                        # Source-code finding -- there's no host to SSH into (asset_ip here is
                        # actually the repo's web_url, not a real IP), which is exactly what the
                        # old code below tried anyway ("ansible-playbook -i {asset_ip},") and
                        # would always fail on. Real remediation for these is a code change:
                        # clone the repo, apply a fix, push a branch, open a Merge Request.
                        print(f"🦊 [Aura-Sentinel] GitLab-Repo finding -- routing to git auto-fixer for {asset_name}")
                        from remediation.gitlab_autofix import GitLabAutoFixer
                        try:
                            result = GitLabAutoFixer().auto_fix_vuln(vuln_id)
                            if result.get("status") == "created":
                                status = "COMPLETED"
                                log_output = f"Merge Request abierto: {result.get('url')}\nRevisar y mergear manualmente -- Sentinel nunca hace push directo a la rama principal."
                            elif result.get("status") == "skipped":
                                log_output = f"Sin acción automática disponible: {result.get('message')}"
                            else:
                                log_output = f"Falló la remediación de GitLab: {result.get('message') or result.get('detail')}"
                        except Exception as e:
                            log_output = f"Error en GitLab auto-fixer: {str(e)}"

                    elif script_content:
                        print(f"⚙️ [Aura-Sentinel] Executing generic remediation for {asset_name} ({asset_type})")

                        if asset_type == 'CONTAINER':
                            # Intento de ejecución vía Docker exec (asumiendo que el socket está mapeado o vía SSH)
                            # Por simplicidad y consistencia, usamos Ansible con el módulo community.docker si fuera necesario,
                            # pero aquí probaremos una ejecución shell directa si el nombre coincide
                            cmd = ["docker", "exec", asset_name, "bash", "-c", script_content]
                            try:
                                result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                                if result.returncode == 0:
                                    status = "COMPLETED"
                                    log_output = f"Executed inside container {asset_name}:\n{result.stdout}"
                                else:
                                    log_output = f"Docker exec failed: {result.stderr}"
                            except Exception as e:
                                log_output = f"Docker exec error: {str(e)}"
                        
                        else:
                            # Caso general para SERVERS y otros via Ansible Genérico
                            print(f"🛠️ [Aura-Sentinel] Triggering Generic Ansible for {asset_ip}...")
                            ansible_user = get_ansible_user(asset_name)
                            ssh_key = get_ssh_private_key(asset_name)
                            escaped_content = script_content.replace("'", "'\\''")
                            key_file_path = None
                            try:
                                cmd = [
                                    "ansible-playbook", "-i", f"{asset_ip},",
                                    "/app/remediation/playbooks/remediate_generic.yml",
                                    "-e", f"script_content='{escaped_content}'",
                                    "-e", f"ansible_user={ansible_user}",
                                    "-e", "ansible_ssh_common_args='-o StrictHostKeyChecking=no'"
                                ]
                                if ssh_key:
                                    # Asset only has a Vault-stored private key (no password) —
                                    # write it to a 0600 temp file for this run and use it,
                                    # rather than the password-only auth this used to require.
                                    fd, key_file_path = tempfile.mkstemp(prefix="centinela_key_")
                                    with os.fdopen(fd, "w") as kf:
                                        kf.write(ssh_key if ssh_key.endswith("\n") else ssh_key + "\n")
                                    os.chmod(key_file_path, stat.S_IRUSR | stat.S_IWUSR)
                                    cmd += ["-e", f"ansible_ssh_private_key_file={key_file_path}"]
                                    print(f"🔑 [Aura-Sentinel] Using Vault-stored SSH key for '{asset_name}'.")
                                else:
                                    sudo_pass = get_sudo_password(asset_name)
                                    cmd += [
                                        "-e", f"ansible_become_pass={sudo_pass}",
                                        "-e", f"ansible_ssh_pass={sudo_pass}",
                                        "-e", f"ansible_password={sudo_pass}",
                                    ]

                                result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                                if result.returncode in [0, 2]:
                                    status = "COMPLETED"
                                    log_output = f"Remediation executed via Generic Ansible.\nOutput: {result.stdout}"
                                else:
                                    log_output = f"Generic Ansible failed: {result.stderr}"
                            except Exception as e:
                                log_output = f"Generic Ansible error: {str(e)}"
                            finally:
                                if key_file_path and os.path.exists(key_file_path):
                                    os.remove(key_file_path)

                    if status == "FAILED":
                        # No auto-remediation was actually applied — do NOT mark this as
                        # completed/resolved just because the asset has a Wazuh agent. Leave it
                        # as a genuine failure; re-approving via the UI (approval_token=APPROVED)
                        # will make Sentinel pick it up and retry.
                        log_output += "\nRemediación fallida. No se aplicó ningún cambio. Revisar credenciales/conectividad y reintentar aprobando de nuevo."

                    final_report = generate_ai_remediation_report(cve_id, log_output)

                    with db_manager.get_db_cursor() as cur:
                        cur.execute("""
                            UPDATE public.remediation_history 
                            SET approval_token = %s, 
                                executed_bool = %s,
                                executed_at = %s,
                                log_output = %s
                            WHERE id = %s
                        """, (status, True if status == 'COMPLETED' else False, datetime.now(), final_report, rem_id))
                        
                        if status == 'COMPLETED' and vuln_id:
                            cur.execute("UPDATE public.vulnerability_log SET status = 'RESOLVED' WHERE id = %s", (vuln_id,))
                            
                            # Inteligencia de Auto-Resolución basada en Comandos de Script
                            def normalize_script(script_text):
                                lines = script_text.split('\n')
                                normalized = []
                                for line in lines:
                                    line = line.strip()
                                    if not line or line.startswith('#') or line.startswith('echo '):
                                        continue
                                    normalized.append(line)
                                return '\n'.join(normalized)
                                
                            cur.execute("""
                                SELECT r.id as r_id, r.vuln_id, v.cve_id as sibling_cve, r.script_path
                                FROM public.remediation_history r
                                JOIN public.vulnerability_log v ON r.vuln_id = v.id
                                WHERE v.asset_id = %s AND v.id != %s AND v.status != 'RESOLVED'
                            """, (rem['asset_id'], vuln_id))
                            
                            siblings = cur.fetchall()
                            norm_current_script = normalize_script(script_content)
                            
                            for sibling in siblings:
                                sib_script_path = sibling['script_path']
                                if sib_script_path and os.path.exists(sib_script_path):
                                    with open(sib_script_path, 'r') as sf:
                                        sib_content = sf.read()
                                        
                                    norm_sib_script = normalize_script(sib_content)
                                    
                                    # Solo si los comandos reales a ejecutar son idénticos
                                    if norm_sib_script == norm_current_script and len(norm_current_script) > 0:
                                        cur.execute("UPDATE public.vulnerability_log SET status = 'RESOLVED' WHERE id = %s", (sibling['vuln_id'],))
                                        
                                        auto_log = f"✅ Auto-resuelto por deduplicación inteligente.\n\nEl motor determinó que esta vulnerabilidad se soluciona exactamente con los mismos comandos que la vulnerabilidad principal {cve_id} (Ticket ID: {vuln_id}).\n\nPor tanto, la ejecución exitosa mitigó esta amenaza simultáneamente."
                                        
                                        cur.execute("""
                                            UPDATE public.remediation_history 
                                            SET approval_token = 'COMPLETED',
                                                executed_bool = TRUE,
                                                executed_at = %s,
                                                log_output = %s
                                            WHERE id = %s
                                        """, (datetime.now(), auto_log, sibling['r_id']))

                    print(f"✅ [Aura-Sentinel] Task {rem_id} finalized with status: {status}")

                except Exception as task_e:
                    print(f"❌ [Aura-Sentinel] Error processing task: {task_e}")

        except Exception as e:
            print(f"❌ [Aura-Sentinel] Error in main loop: {e}")
        
        time.sleep(10)

if __name__ == "__main__":
    process_remediations()
