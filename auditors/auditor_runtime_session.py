"""
Centinela-AI — runtime session audit (scan_engine: runtime-session). The automatic counterpart of a manual QA run with a browser extension that
reads the console: it logs in with the TEST credentials stored for each profile of an application (core/test_credentials.py, Vault) and reports
what the browser exposes while a user works. Deterministic: no AI model, no clicks beyond the login submit.

Findings (the secret/personal values never leave the browser container: the worker masks them):
  RUNTIME-TOKEN-IN-CONSOLE      HIGH    a JWT / bearer token is printed in the browser console
  RUNTIME-PII-IN-RESPONSE       HIGH    a non-admin profile receives JSON containing CURP / RFC / emails (count per endpoint, masked sample)
  RUNTIME-AUTH-ERRORS           MEDIUM  several 401/403 answers while a logged-in user works (e.g. a token refresh that fails intermittently)
  RUNTIME-SERVER-ERRORS         MEDIUM  5xx answers while browsing
  RUNTIME-TOKEN-IN-STORAGE      LOW     a JWT sits in localStorage/sessionStorage (key names only)
  RUNTIME-SESSION-NOT-EXERCISED INFO    marker: the login did not complete, so nothing behind it was audited (says why)
  Session management (OWASP ASVS 5.0 V7, NIST SP 800-63B-4; rules/common/security.md "Autenticación y sesión"):
  RUNTIME-SESSION-FIXATION      HIGH    a session cookie keeps the value it had before the login (the session id is not renewed)
  RUNTIME-LOGOUT-NOT-INVALIDATING HIGH  after logging out, a GET that needs the session still answers with the OLD cookies/token
  RUNTIME-JWT-UNSIGNED          HIGH    a bearer JWT declares alg "none"
  RUNTIME-COOKIE-FLAGS          MEDIUM  a session cookie without Secure (over https) or HttpOnly, or with SameSite=None
  RUNTIME-TOKEN-LONG-LIVED      MEDIUM  a bearer JWT lives longer than RUNTIME_MAX_TOKEN_MINUTES (default 60, the AAL2 idle maximum) or has no exp
  RUNTIME-LOGOUT-NOT-EXERCISED  INFO    marker: the logout check could not run (no logout control found, or no GET needed the session; says why)
  Idle timeout (opt-in, RUNTIME_IDLE_PROBE_MINUTES > 0; its own scan_engine "runtime-session-idle" so a normal run never closes its finding):
  RUNTIME-SESSION-IDLE-NOT-ENFORCED MEDIUM  after N minutes with no request at all, the session still answers (set N a few minutes above
                                            the policy idle limit, e.g. 35 for 30). A probe that could not run blocks that engine's reconcile.
  Not checked here: the absolute session length (12-24 h of waiting; QA scenarios SES and the idp-config audit of the identity provider),
  MFA and the password policy (idp-config).

Limits stated in every finding: it sees only the routes it was given/visited; PII in a response is reported for non-admin profiles, but whether that
profile is ENTITLED to the data is a decision for the application owner. It runs in the Dockerfile.a11y sibling container (Chromium never enters the main images).
"""
import logging
import os
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from centinela_core import browser

from core import db_manager, deduplication_engine as de, test_credentials as tc
from core.scan_outcome import ScanOutcome

logger = logging.getLogger(__name__)
ENGINE = "runtime-session"
IMAGE = "centinela-a11y:latest"
NETWORK = "aura-network"
ENGINE_IDLE = "runtime-session-idle"
MAX_TOKEN_MINUTES = int(os.getenv("RUNTIME_MAX_TOKEN_MINUTES", "60"))
IDLE_PROBE_MINUTES = float(os.getenv("RUNTIME_IDLE_PROBE_MINUTES", "0") or 0)
_WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "runtime_session_worker.py")


def _path(url: str) -> str:
    u = urlparse(url)
    return re.sub(r"/\d{2,}(?=/|$)", "/{id}", u.path or "/")


def findings_from_result(res: Dict[str, Any], role: str, kind: str, login_url: str) -> List[Dict[str, Any]]:
    """Pure: the worker's JSON -> findings. `role`/`kind` come from the credential profile."""
    scope = f"_Perfil de prueba: {role}. Ejecución con Chromium, solo las rutas visitadas._"
    out: List[Dict[str, Any]] = []
    if not res.get("login_ok"):
        why = "; ".join(res.get("errors", [])[:2]) or "la página de inicio de sesión sigue visible tras enviar el formulario"
        return [{"cve_id": "RUNTIME-SESSION-NOT-EXERCISED", "severity": "INFO", "url_path": login_url,
                 "description": f"No se pudo iniciar sesión como «{role}», así que no se auditó nada tras el login: {why}. Revisa la URL de inicio de sesión, los campos y la credencial. {scope}"}]
    secrets = [c for c in res.get("console", []) if c.get("secret")]
    if secrets:
        out.append({"cve_id": "RUNTIME-TOKEN-IN-CONSOLE", "severity": "HIGH", "url_path": _path(secrets[0].get("url", login_url)),
                    "description": (f"La consola del navegador muestra un token de sesión en {len(secrets)} mensaje(s) (valor enmascarado: `{secrets[0]['secret']}`). Cualquiera con acceso al equipo, o una extensión "
                                    f"maliciosa, puede copiarlo y reutilizar la sesión (CWE-532). Quitar los registros de depuración (p. ej. `debug` de STOMP) en QA y en producción. {scope}")})
    if kind != "admin":
        by_url: Dict[str, List[Dict[str, Any]]] = {}
        for p in res.get("pii", []):
            by_url.setdefault(_path(p["url"]), []).append(p)
        for path, items in by_url.items():
            kinds = ", ".join(f"{i['count']} × **{i['kind']}** (muestra `{i['sample']}`)" for i in items)
            out.append({"cve_id": "RUNTIME-PII-IN-RESPONSE", "severity": "HIGH", "url_path": path,
                        "description": (f"`{path}` devolvió datos personales al perfil «{role}»: {kinds}. Verifica que este perfil tenga derecho a ver esos datos de otras personas; "
                                        f"si no, es un control de acceso roto con exposición de datos (OWASP A01). {scope}")})
    denied: Dict[str, int] = {}
    errors5: Dict[str, int] = {}
    for r in res.get("responses", []):
        if r["status"] in (401, 403):
            denied[_path(r["url"])] = denied.get(_path(r["url"]), 0) + 1
        elif r["status"] >= 500:
            errors5[_path(r["url"])] = errors5.get(_path(r["url"]), 0) + 1
    for path, n in denied.items():
        if n >= 3:
            out.append({"cve_id": "RUNTIME-AUTH-ERRORS", "severity": "MEDIUM", "url_path": path,
                        "description": f"`{path}` respondió 401/403 {n} veces mientras el perfil «{role}» trabajaba con la sesión iniciada. Si es un refresco de token, explica los cierres de sesión inesperados (tiempo de vida del token frente al intervalo de renovación). {scope}"})
    for path, n in errors5.items():
        out.append({"cve_id": "RUNTIME-SERVER-ERRORS", "severity": "MEDIUM", "url_path": path,
                    "description": f"`{path}` respondió error del servidor (5xx) {n} vez/veces al perfil «{role}». {scope}"})
    for s in res.get("storage", []):
        out.append({"cve_id": "RUNTIME-TOKEN-IN-STORAGE", "severity": "LOW", "url_path": _path(login_url),
                    "description": f"Hay un JWT guardado en `{s['area']}` (clave `{s['key']}`): lo puede leer cualquier script de la página (riesgo XSS). {scope}"})
    out += session_findings(res.get("session") or {}, role, login_url, scope)
    return out


def session_findings(ses: Dict[str, Any], role: str, login_url: str, scope: str) -> List[Dict[str, Any]]:
    """Pure: the worker's `session` block -> findings (ASVS 5.0 V7). Values arrive already masked."""
    out: List[Dict[str, Any]] = []
    where = _path(login_url)
    ref = "OWASP ASVS 5.0 V7; regla «Autenticación y sesión» de `rules/common/security.md`"
    if ses.get("fixation"):
        names = ", ".join(f"`{n}`" for n in ses["fixation"])
        out.append({"cve_id": "RUNTIME-SESSION-FIXATION", "severity": "HIGH", "url_path": where,
                    "description": (f"La cookie de sesión {names} conserva tras el inicio de sesión de «{role}» el mismo valor que tenía antes: el identificador "
                                    f"de sesión no se renueva, y quien fije ese valor antes del login hereda la sesión (CWE-384). Renovar la sesión al autenticar "
                                    f"(`changeSessionId()` en Spring, `request.session.regenerate()` en Express). {ref}. {scope}")})
    for c in ses.get("cookie_issues", []):
        out.append({"cve_id": "RUNTIME-COOKIE-FLAGS", "severity": "MEDIUM", "url_path": where,
                    "description": (f"La cookie de sesión `{c['name']}` ({c.get('domain', '')}) está {', '.join(c['issues'])}. Una cookie de sesión lleva Secure, "
                                    f"HttpOnly y SameSite=Lax o Strict (CWE-614, CWE-1004). {ref}. {scope}")})
    for t in ses.get("tokens", []):
        if str(t.get("alg", "")).lower() == "none":
            out.append({"cve_id": "RUNTIME-JWT-UNSIGNED", "severity": "HIGH", "url_path": where,
                        "description": f"Un JWT enviado como Bearer (`{t.get('sample', '')}`) declara `alg: none`: no está firmado y cualquiera puede fabricarlo (CWE-347). {ref}. {scope}"})
        life = t.get("lifetime_s")
        if not t.get("has_exp") or (life is not None and life / 60 > MAX_TOKEN_MINUTES):
            what = "no tiene `exp` (no vence)" if not t.get("has_exp") else f"vive {life / 60:g} min (más de {MAX_TOKEN_MINUTES} min)"
            out.append({"cve_id": "RUNTIME-TOKEN-LONG-LIVED", "severity": "MEDIUM", "url_path": where,
                        "description": (f"Un access token enviado como Bearer (`{t.get('sample', '')}`) {what}. Un token robado sirve todo ese tiempo aunque el usuario "
                                        f"cierre sesión: access token de vida corta y refresh token con rotación (RFC 9700). {ref}. {scope}")})
    lo = ses.get("logout") or {}
    if lo.get("tested") and not lo.get("invalidated"):
        out.append({"cve_id": "RUNTIME-LOGOUT-NOT-INVALIDATING", "severity": "HIGH", "url_path": _path(lo.get("url", login_url)),
                    "description": (f"Después de cerrar la sesión de «{role}», `{_path(lo.get('url', login_url))}` siguió respondiendo {lo.get('status_after_logout')} con la "
                                    f"cookie o el token anteriores (sin ellos responde 401/403/redirección): el cierre de sesión no invalida la sesión en el servidor (CWE-613). "
                                    f"Invalidar la sesión y revocar los tokens en el servidor y en el proveedor de identidad. {ref}. {scope}")})
    elif not lo.get("tested") and lo.get("why"):
        out.append({"cve_id": "RUNTIME-LOGOUT-NOT-EXERCISED", "severity": "INFO", "url_path": where,
                    "description": f"No se comprobó que cerrar la sesión de «{role}» la invalide: {lo['why']}. {scope}"})
    return out


def idle_findings(idle: Dict[str, Any], role: str, login_url: str) -> List[Dict[str, Any]]:
    """Pure: the worker's `session.idle` block -> the idle-timeout finding (ASVS 5.0 V7.3, NIST SP 800-63B-4 AAL2 inactivity limit)."""
    if not idle.get("tested") or idle.get("expired"):
        return []
    return [{"cve_id": "RUNTIME-SESSION-IDLE-NOT-ENFORCED", "severity": "MEDIUM", "url_path": _path(idle.get("url", login_url)),
             "description": (f"La sesión de «{role}» sigue aceptada después de {idle.get('minutes', 0):g} minutos sin ninguna petición: "
                             f"`{idle.get('url', '')}` respondió {idle.get('status_after_idle')} con las cookies/token de antes de la espera. "
                             f"El servidor no cierra la sesión por inactividad (CWE-613); la política de sesión fija el límite (AAL2: 30-60 min). "
                             f"Vencerla en el servidor (timeout de la sesión o del refresh token en el proveedor de identidad), no solo en el navegador. "
                             f"OWASP ASVS 5.0 V7.3; regla «Autenticación y sesión» de `rules/common/security.md`.")}]


def run_worker(cfg: Dict[str, Any], timeout: int = 240) -> Dict[str, Any]:
    """Run the browser container (centinela_core.browser). The credentials travel on its stdin, never in argv/env
    (so `docker inspect`/`ps` do not show them); on timeout the container is removed by name instead of left running."""
    out = browser.run_script_file(_WORKER, cfg, IMAGE, network=NETWORK, timeout=timeout, name_prefix="runtime-session")
    out.pop("_stderr", None)
    return out


def run_runtime_session_audit(asset_name: str, asset_id: Optional[str], routes: Optional[List[str]] = None, client=None) -> List[Dict[str, Any]]:
    """Use every profile that has credentials. No credentials -> an honest empty result (nothing is invented)."""
    raw = tc.read_raw(asset_name, client)
    app_login = raw.get("app_login") or {}
    ui = raw.get("login_ui") or {}
    login_url = ui.get("url") or raw.get("base_url") or ""
    roles = [r for r in raw.get("roles", []) if r.get("username") and r.get("password")]
    if not roles or not login_url:
        logger.info("runtime-session: %s has no profile with credentials or no login URL; nothing exercised", asset_name)
        return []
    findings: List[Dict[str, Any]] = []
    outcome = ScanOutcome(ENGINE, asset_name)       # a profile whose worker failed was not exercised: its findings cannot be closed
    for r in roles:
        cfg = {"login_url": login_url, "username": r["username"], "password": r["password"], "routes": routes or ui.get("routes", []),
               "user_selector": ui.get("user_selector"), "pass_selector": ui.get("pass_selector"), "submit_selector": ui.get("submit_selector"),
               "logout_selector": ui.get("logout_selector")}
        try:
            res = run_worker(cfg)
        except Exception as exc:
            logger.error("runtime-session worker failed for %s / %s", asset_name, r.get("name"), exc_info=True)
            outcome.failed(f"profile:{r.get('name', '?')}", exc)
            continue
        findings += findings_from_result(res, r.get("name", "?"), r.get("kind", "user"), login_url)
    if asset_id is not None:
        _persist(findings, asset_id, outcome)
    if IDLE_PROBE_MINUTES > 0:
        findings += idle_probe(asset_name, asset_id, cfg, r.get("name", "?"), login_url)
    return findings


def idle_probe(asset_name: str, asset_id: Optional[str], cfg: Dict[str, Any], role: str, login_url: str) -> List[Dict[str, Any]]:
    """One extra worker run with the LAST profile: wait IDLE_PROBE_MINUTES without any request, then check the session expired."""
    outcome = ScanOutcome(ENGINE_IDLE, asset_name)
    findings: List[Dict[str, Any]] = []
    try:
        res = run_worker({**cfg, "idle_minutes": IDLE_PROBE_MINUTES}, timeout=240 + int(IDLE_PROBE_MINUTES * 60))
        idle = (res.get("session") or {}).get("idle") or {}
        if not idle.get("tested"):
            outcome.failed("idle-probe", RuntimeError(idle.get("why") or "el inicio de sesión no se completó"))
        findings = idle_findings(idle, role, login_url)
    except Exception as exc:
        logger.error("runtime-session idle probe failed for %s", asset_name, exc_info=True)
        outcome.failed("idle-probe", exc)
    if asset_id is not None:
        _persist(findings, asset_id, outcome, engine=ENGINE_IDLE)
    return findings


def _persist(findings: List[Dict[str, Any]], asset_id: str, outcome: Optional[ScanOutcome] = None, engine: str = ENGINE) -> None:
    active = set()
    with db_manager.get_db_cursor() as cur:
        for f in findings:
            loc = f["url_path"]
            active.add(de.calculate_fingerprint(asset_id, f["cve_id"], loc))
            de.log_finding_deduplicated(cur, asset_id, f["cve_id"], f["severity"], f["description"], url_path=loc, scan_engine=engine, preserve_status=True)
        if outcome is None or outcome.may_reconcile():
            de.reconcile_resolved_findings(cur, asset_id, engine, active)


def run(asset_id: str, endpoint: str = ""):
    """auditor_ext entrypoint: no-op (honest, logged) unless the asset has stored test credentials and a browser login URL."""
    name = None
    with db_manager.get_db_cursor() as cur:
        cur.execute("SELECT asset_name FROM public.infra_inventory WHERE id = %s", (asset_id,))
        row = cur.fetchone()
        name = row[0] if row else None
    if not name:
        return []
    return run_runtime_session_audit(name, asset_id)
