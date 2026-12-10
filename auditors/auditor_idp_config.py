"""
Identity-provider configuration auditor (scan_engine: idp-config) for Authentik.

Checks the authentication and session policy that lives in the IdP, not in the applications (OWASP ASVS 5.0 V6/V7, NIST SP 800-63B-4
AAL2; kit rule "Autenticación y sesión" and the organization policy kit/add/.agent/session-policy.json):

  IDP-NO-PASSWORD-POLICY            HIGH    no Password Policy exists
  IDP-PASSWORD-TOO-SHORT            HIGH    a Password Policy allows fewer than 8 characters (the minimum even with MFA)
  IDP-PASSWORD-SHORT-WITHOUT-MFA    MEDIUM  minimum below 15: only valid where every login also asks for a second factor
  IDP-PASSWORD-NO-BREACH-CHECK      MEDIUM  the policy does not check Have I Been Pwned
  IDP-PASSWORD-COMPOSITION-RULES    LOW     uppercase/digit/symbol quotas (NIST: composition rules SHALL NOT be imposed)
  IDP-NO-BRUTE-FORCE-PROTECTION     HIGH    no Reputation Policy exists (no lockout/backoff for failed logins)
  IDP-NO-MFA-STAGE                  HIGH    no Authenticator Validation stage exists
  IDP-FLOW-WITHOUT-MFA              MEDIUM  an authentication flow has no Authenticator Validation stage bound
  IDP-NO-PHISHING-RESISTANT-MFA     MEDIUM  no validation stage accepts WebAuthn (AAL2 must offer a phishing-resistant option)
  IDP-MFA-SMS-ONLY                  MEDIUM  a validation stage accepts only SMS
  IDP-SESSION-TOO-LONG              MEDIUM  a User Login stage keeps the session longer than the policy, or without limit (seconds=0)
  IDP-ACCESS-TOKEN-LONG-LIVED       MEDIUM  an OAuth2 provider issues access tokens valid longer than RUNTIME_MAX_TOKEN_MINUTES (60)
  IDP-REFRESH-TOKEN-LONG-LIVED      MEDIUM  an OAuth2 provider issues refresh tokens valid longer than the absolute session maximum
  IDP-CONFIG-AUDIT                  INFO    marker: what was read and what could not be read (that part was NOT evaluated)

Read-only: only GET requests with a token of a read-only service account. Configuration (centinela-ai container):
  AUTHENTIK_API_TOKEN    token of the read-only service account (required; without it run() does nothing and logs why)
  AUTHENTIK_API_URL      API base URL (default AUTHENTIK_URL)
  AUTHENTIK_AUDIT_ASSET  inventory name of the asset that receives the findings (default: the asset whose endpoint resolves to the
                         same address as the API URL)
  AUTH_CA_BUNDLE         CA bundle of the internal certificate (preferred; the same variable core/auth.py uses)
  AUTHENTIK_VERIFY_TLS   "false" only as a last resort when the CA bundle is not available (default: verify)
When the scanned asset is not the Authentik host, run() does nothing; nothing is invented. A list the token cannot read is reported in the
marker as not evaluated and blocks closing old findings (ScanOutcome).
Limits: a policy or stage that exists but is not bound to any flow still counts as present (bindings are checked only for the MFA stage
of authentication flows); risk-based MFA expressed in expression policies is not interpreted.
"""
import json
import logging
import os
import re
import socket
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

import requests

from core.scan_outcome import ScanOutcome

logger = logging.getLogger(__name__)
ENGINE = "idp-config"
MARKER = "IDP-CONFIG-AUDIT"
MAX_TOKEN_MINUTES = int(os.getenv("RUNTIME_MAX_TOKEN_MINUTES", "60"))
POLICY_FILE = Path(__file__).resolve().parents[1] / "kit" / "add" / ".agent" / "session-policy.json"
REF = "OWASP ASVS 5.0 V6/V7, NIST SP 800-63B-4 (AAL2); regla «Autenticación y sesión» del kit"

LISTS = {
    "password_policies": "/api/v3/policies/password/",
    "reputation_policies": "/api/v3/policies/reputation/",
    "validate_stages": "/api/v3/stages/authenticator/validate/",
    "login_stages": "/api/v3/stages/user_login/",
    "oauth2_providers": "/api/v3/providers/oauth2/",
    "auth_flows": "/api/v3/flows/instances/?designation=authentication",
}
_UNITS = {"weeks": 10080, "days": 1440, "hours": 60, "minutes": 1, "seconds": 1 / 60, "microseconds": 1 / 6e7, "milliseconds": 1 / 60000}


def load_policy() -> Dict[str, float]:
    """Absolute session maximum (hours) and minimum password lengths from the organization policy; NIST AAL2 maxima if it cannot be read.
    The IdP serves staff too, so the session limit checked here is the AAL2 maximum (24 h) unless the policy is stricter for all."""
    pol = {"absolute_h": 24.0, "min_with_mfa": 8, "min_single_factor": 15}
    try:
        data = json.loads(POLICY_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.info("idp-config: session policy not readable (%s); using NIST AAL2 maxima", exc)
        return pol
    pw = data.get("contrasena") or {}
    pol["min_with_mfa"] = int(pw.get("minimo_con_mfa", pol["min_with_mfa"]))
    pol["min_single_factor"] = int(pw.get("minimo_un_factor", pol["min_single_factor"]))
    return pol


def duration_minutes(value: Any) -> Optional[float]:
    """Authentik timedelta string ("hours=1;minutes=30", "days=30", "seconds=0") in minutes; None if not understood."""
    if not isinstance(value, str) or not value.strip():
        return None
    total = 0.0
    for part in value.split(";"):
        m = re.fullmatch(r"\s*(\w+)\s*=\s*(\d+(?:\.\d+)?)\s*", part)
        if not m or m.group(1) not in _UNITS:
            return None
        total += float(m.group(2)) * _UNITS[m.group(1)]
    return total


def _f(cve: str, sev: str, where: str, text: str) -> Dict[str, Any]:
    return {"cve_id": cve, "severity": sev, "url_path": where, "description": f"{text} {REF}."}


def evaluate_passwords(policies: List[Dict[str, Any]], pol: Dict[str, float]) -> List[Dict[str, Any]]:
    if not policies:
        return [_f("IDP-NO-PASSWORD-POLICY", "HIGH", "authentik:policies/password",
                   "Authentik no tiene ninguna Password Policy: la longitud mínima y la comprobación de contraseñas filtradas no se aplican.")]
    out = []
    for p in policies:
        name, where = p.get("name", "?"), f"authentik:policies/password/{p.get('name', '?')}"
        length = p.get("length_min") or 0
        if length < pol["min_with_mfa"]:
            out.append(_f("IDP-PASSWORD-TOO-SHORT", "HIGH", where,
                          f"La Password Policy «{name}» acepta contraseñas de {length} caracteres; el mínimo es {pol['min_with_mfa']:g} incluso con MFA."))
        elif length < pol["min_single_factor"]:
            out.append(_f("IDP-PASSWORD-SHORT-WITHOUT-MFA", "MEDIUM", where,
                          f"La Password Policy «{name}» acepta {length} caracteres: solo vale donde todo inicio de sesión pide además un segundo "
                          f"factor; si la contraseña es el único factor, el mínimo es {pol['min_single_factor']:g}."))
        if not p.get("check_have_i_been_pwned"):
            out.append(_f("IDP-PASSWORD-NO-BREACH-CHECK", "MEDIUM", where,
                          f"La Password Policy «{name}» no compara las contraseñas contra listas de contraseñas filtradas (Have I Been Pwned)."))
        quotas = [k for k in ("amount_uppercase", "amount_lowercase", "amount_digits", "amount_symbols") if (p.get(k) or 0) > 0]
        if quotas:
            out.append(_f("IDP-PASSWORD-COMPOSITION-RULES", "LOW", where,
                          f"La Password Policy «{name}» exige cuotas de composición ({', '.join(quotas)}); NIST pide no imponerlas: "
                          f"empujan a contraseñas predecibles. Mejor longitud y comprobación de filtradas."))
    return out


def evaluate_mfa(stages: List[Dict[str, Any]], flows: Optional[List[Dict[str, Any]]],
                 bindings: Optional[Dict[str, List[Dict[str, Any]]]]) -> List[Dict[str, Any]]:
    if not stages:
        return [_f("IDP-NO-MFA-STAGE", "HIGH", "authentik:stages/authenticator_validate",
                   "Authentik no tiene ninguna etapa Authenticator Validation: ningún flujo puede pedir un segundo factor.")]
    out = []
    if not any("webauthn" in (s.get("device_classes") or []) for s in stages):
        out.append(_f("IDP-NO-PHISHING-RESISTANT-MFA", "MEDIUM", "authentik:stages/authenticator_validate",
                      "Ninguna etapa Authenticator Validation acepta WebAuthn/passkeys; a partir de AAL2 se ofrece al menos una opción resistente a phishing."))
    for s in stages:
        if (s.get("device_classes") or []) == ["sms"]:
            out.append(_f("IDP-MFA-SMS-ONLY", "MEDIUM", f"authentik:stages/authenticator_validate/{s.get('name', '?')}",
                          f"La etapa «{s.get('name', '?')}» solo acepta SMS como segundo factor; SMS queda solo como respaldo (TOTP o WebAuthn como principal)."))
    if flows is not None and bindings is not None:
        validate_pks = {str(s.get("pk")) for s in stages}
        for fl in flows:
            bound = bindings.get(str(fl.get("pk")))
            if bound is None:
                continue                                              # bindings of this flow were not readable: not evaluated
            if not any(str(b.get("stage")) in validate_pks for b in bound):
                out.append(_f("IDP-FLOW-WITHOUT-MFA", "MEDIUM", f"authentik:flows/{fl.get('slug', '?')}",
                              f"El flujo de autenticación «{fl.get('slug', '?')}» no tiene etapa Authenticator Validation: nunca pide segundo factor. "
                              f"El personal y las cuentas con privilegios lo requieren siempre; los ciudadanos, según riesgo."))
    return out


def evaluate_sessions(login_stages: Optional[List[Dict[str, Any]]], providers: Optional[List[Dict[str, Any]]],
                      pol: Dict[str, float]) -> List[Dict[str, Any]]:
    out = []
    limit = pol["absolute_h"] * 60
    for s in login_stages or []:
        minutes = duration_minutes(s.get("session_duration"))
        where = f"authentik:stages/user_login/{s.get('name', '?')}"
        if minutes == 0:
            out.append(_f("IDP-SESSION-TOO-LONG", "MEDIUM", where,
                          f"La etapa User Login «{s.get('name', '?')}» tiene session_duration=0: la sesión dura lo que el navegador, sin máximo en el servidor "
                          f"(máximo {pol['absolute_h']:g} h)."))
        elif minutes is not None and minutes > limit:
            out.append(_f("IDP-SESSION-TOO-LONG", "MEDIUM", where,
                          f"La etapa User Login «{s.get('name', '?')}» mantiene la sesión {minutes / 60:g} h; el máximo es {pol['absolute_h']:g} h."))
    for p in providers or []:
        where = f"authentik:providers/oauth2/{p.get('name', '?')}"
        access = duration_minutes(p.get("access_token_validity"))
        if access is not None and access > MAX_TOKEN_MINUTES:
            out.append(_f("IDP-ACCESS-TOKEN-LONG-LIVED", "MEDIUM", where,
                          f"El proveedor OAuth2 «{p.get('name', '?')}» emite access tokens de {access:g} min (máximo {MAX_TOKEN_MINUTES} min): un token robado "
                          f"sirve todo ese tiempo aunque el usuario cierre sesión."))
        refresh = duration_minutes(p.get("refresh_token_validity"))
        if refresh is not None and refresh > limit:
            out.append(_f("IDP-REFRESH-TOKEN-LONG-LIVED", "MEDIUM", where,
                          f"El proveedor OAuth2 «{p.get('name', '?')}» emite refresh tokens de {refresh / 60:g} h: la sesión se puede renovar más allá del "
                          f"máximo de {pol['absolute_h']:g} h sin volver a autenticarse."))
    return out


def evaluate(data: Dict[str, Optional[List[Dict[str, Any]]]], bindings: Optional[Dict[str, List[Dict[str, Any]]]],
             pol: Dict[str, float]) -> List[Dict[str, Any]]:
    """Pure. `data[name] is None` means that list could not be read: its checks are skipped, never turned into a finding."""
    out: List[Dict[str, Any]] = []
    if data.get("password_policies") is not None:
        out += evaluate_passwords(data["password_policies"], pol)
    if data.get("reputation_policies") is not None and not data["reputation_policies"]:
        out.append(_f("IDP-NO-BRUTE-FORCE-PROTECTION", "HIGH", "authentik:policies/reputation",
                      "Authentik no tiene ninguna Reputation Policy: los intentos fallidos de inicio de sesión no tienen bloqueo ni espera progresiva."))
    if data.get("validate_stages") is not None:
        out += evaluate_mfa(data["validate_stages"], data.get("auth_flows"), bindings)
    out += evaluate_sessions(data.get("login_stages"), data.get("oauth2_providers"), pol)
    return out


def marker(data: Dict[str, Optional[List[Dict[str, Any]]]], bindings_ok: bool) -> Dict[str, Any]:
    read = [k for k, v in data.items() if v is not None]
    missing = [k for k, v in data.items() if v is None] + ([] if bindings_ok else ["flow_bindings"])
    text = (f"Configuración de Authentik leída por API (solo lectura): {', '.join(read) or 'nada'}."
            + (f" NO EVALUADO (sin permiso o error de lectura): {', '.join(missing)}." if missing else ""))
    return {"cve_id": MARKER, "severity": "INFO", "url_path": MARKER, "description": text}


# --------------------------------------------------------------------------- API (read-only)
def fetch_list(get: Callable[[str], Any], path: str) -> Optional[List[Dict[str, Any]]]:
    """All pages of an Authentik list endpoint; None if any page cannot be read (the check is then not evaluated)."""
    results: List[Dict[str, Any]] = []
    sep = "&" if "?" in path else "?"
    page = 1
    while page:
        try:
            resp = get(f"{path}{sep}page={page}&page_size=100")
        except requests.RequestException as exc:
            logger.warning("idp-config: %s not readable: %s", path, exc)
            return None
        if resp.status_code != 200:
            logger.warning("idp-config: %s answered %s", path, resp.status_code)
            return None
        body = resp.json()
        results += body.get("results", [])
        page = (body.get("pagination") or {}).get("next") or 0
    return results


def tls_verify():
    """The internal CA bundle (AUTH_CA_BUNDLE, the same one core/auth.py uses) when given; otherwise certificates ARE verified unless
    AUTHENTIK_VERIFY_TLS=false. The token is never sent over an unverified connection by default: without the CA every list fails
    to read and stays NO EVALUADO."""
    ca = os.getenv("AUTH_CA_BUNDLE", "").strip()
    if ca:
        return ca
    return os.getenv("AUTHENTIK_VERIFY_TLS", "true").lower() != "false"


def read_config(base_url: str, token: str, session: Optional[requests.Session] = None):
    s = session or requests.Session()
    s.headers.update({"Authorization": f"Bearer {token}", "Accept": "application/json"})
    verify = tls_verify()

    def get(path: str):
        return s.get(base_url.rstrip("/") + path, timeout=20, verify=verify, allow_redirects=False)

    data = {name: fetch_list(get, path) for name, path in LISTS.items()}
    bindings: Optional[Dict[str, List[Dict[str, Any]]]] = None
    if data["auth_flows"] is not None:
        bindings = {}
        for fl in data["auth_flows"]:
            bound = fetch_list(get, f"/api/v3/flows/bindings/?target={fl.get('pk')}")
            if bound is not None:
                bindings[str(fl.get("pk"))] = bound
    bindings_ok = bindings is not None and len(bindings) == len(data["auth_flows"] or [])
    return data, bindings, bindings_ok


def authentik_target() -> Optional[str]:
    """Base URL of the Authentik API: AUTHENTIK_API_URL, else AUTHENTIK_URL (the one the frontend logs in with)."""
    return (os.getenv("AUTHENTIK_API_URL") or os.getenv("AUTHENTIK_URL") or "").strip() or None


def _ips(host: Optional[str]) -> set:
    if not host:
        return set()
    try:
        return {ai[4][0] for ai in socket.getaddrinfo(host, None)}
    except OSError:
        return set()


def is_idp_asset(endpoint: str, asset_name: str = "") -> bool:
    """The scanned asset is the Authentik host: its name is AUTHENTIK_AUDIT_ASSET, or its endpoint resolves to the same address as the
    Authentik API URL (the inventory registers the server by IP while the API is reached by host name)."""
    wanted = os.getenv("AUTHENTIK_AUDIT_ASSET", "").strip()
    if wanted:
        return asset_name == wanted
    target = authentik_target()
    if not target:
        return False
    ep_host = urlparse(endpoint if "://" in endpoint else f"//{endpoint}").hostname
    idp_host = urlparse(target).hostname
    if not ep_host or not idp_host:
        return False
    return ep_host == idp_host or bool(_ips(ep_host) & _ips(idp_host))


def run(asset_id: str, endpoint: str = "", asset_name: str = "") -> List[Dict[str, Any]]:
    """auditor_ext entrypoint, called for every asset. No-op unless AUTHENTIK_API_TOKEN is set (checked first: without it nothing is
    resolved or requested) and the asset is the Authentik host."""
    token, base = os.getenv("AUTHENTIK_API_TOKEN", "").strip(), authentik_target()
    if not token or not base:
        logger.debug("idp-config: Authentik audit not configured (no service account or API URL); asset %s skipped", asset_id)
        return []
    if not is_idp_asset(endpoint, asset_name):
        return []
    logger.info("idp-config: auditing the Authentik configuration for asset %s", asset_id)
    data, bindings, bindings_ok = read_config(base, token)
    findings = evaluate(data, bindings, load_policy())
    _persist(asset_id, findings, marker(data, bindings_ok), complete=all(v is not None for v in data.values()) and bindings_ok)
    return findings


def _persist(asset_id: str, findings: List[Dict[str, Any]], mark: Dict[str, Any], complete: bool) -> None:
    from core import db_manager, deduplication_engine as de
    outcome = ScanOutcome(ENGINE, asset_id)
    if not complete:
        outcome.failed("authentik-api", RuntimeError(mark["description"]))
    with db_manager.get_db_cursor() as cur:
        active = set()
        for f in [mark] + findings:
            active.add(de.calculate_fingerprint(asset_id, f["cve_id"], f["url_path"]))
            de.log_finding_deduplicated(cur, asset_id, f["cve_id"], f["severity"], f["description"], url_path=f["url_path"],
                                        scan_engine=ENGINE, preserve_status=True)
        if outcome.may_reconcile():
            de.reconcile_resolved_findings(cur, asset_id, ENGINE, active)
