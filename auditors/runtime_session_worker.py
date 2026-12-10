"""Runs INSIDE the Dockerfile.a11y container (headless Chromium, Playwright). Logs in as ONE profile with test credentials and browses the given
routes like a user would, recording what a developer-tools panel would show: console messages, HTTP statuses, and sensitive-looking values in
JSON responses. It also checks the session itself (ASVS 5.0 V7): whether the session cookie changes at login (fixation), the cookie
attributes, the lifetime and algorithm of the bearer JWTs it sees, and whether logging out invalidates the session (it clicks the
"log out" control, then replays ONE authenticated GET it already made, with the old cookies/token; that GET is first confirmed to be
refused without them). Nothing else is clicked; nothing is posted besides the login form and the logout.
With "idle_minutes" > 0 the run is the IDLE-TIMEOUT probe instead of the logout check: it leaves the page, waits that long without any
request and replays the same kind of GET; the session must have expired.

stdin  : one JSON document {"login_url", "username", "password", "routes": [...], "user_selector", "pass_selector", "submit_selector", "wait_ms",
         "logout_selector", "idle_minutes"}
stdout : ONE JSON document; sensitive values are MASKED here (first 6 characters + '***') so neither real tokens nor real personal data
         ever leave the browser container.
"""
import json
import logging
import re
import sys

_worker_logger = logging.getLogger("centinela.runtime_session_worker")
if not _worker_logger.handlers:
    _h = logging.StreamHandler(sys.stderr)
    _h.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    _worker_logger.addHandler(_h)

JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
CURP = re.compile(r"\b[A-Z]{4}\d{6}[HM][A-Z]{5}[A-Z0-9]\d\b")
RFC = re.compile(r"\b[A-ZÑ&]{3,4}\d{6}[A-Z0-9]{3}\b")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
BEARER = re.compile(r"Bearer\s+[A-Za-z0-9._-]{20,}", re.IGNORECASE)


def mask(v: str) -> str:
    return (v[:6] + "***") if v else ""


SESSION_COOKIE = re.compile(r"sess|sid|auth|token|jwt|connect\.sid|remember", re.I)
LOGOUT_SELECTORS = ("[data-testid*=logout i]", "[aria-label*='cerrar sesión' i]", "[aria-label*=logout i]", "[aria-label*='sign out' i]",
                    "a:has-text('Cerrar sesión')", "button:has-text('Cerrar sesión')", "a:has-text('Salir')", "button:has-text('Salir')",
                    "a:has-text('Log out')", "button:has-text('Log out')", "a:has-text('Logout')", "button:has-text('Logout')",
                    "a:has-text('Sign out')", "button:has-text('Sign out')")


def session_cookies(cookies):
    """Cookies whose NAME looks like a session/auth cookie (values never leave this function unmasked)."""
    return [c for c in cookies if SESSION_COOKIE.search(c.get("name", ""))]


def fixation(before, after):
    """Names of session cookies whose value did NOT change across the login (same name, domain and path)."""
    old = {(c["name"], c.get("domain"), c.get("path")): c.get("value") for c in session_cookies(before)}
    return sorted({c["name"] for c in session_cookies(after)
                   if old.get((c["name"], c.get("domain"), c.get("path"))) not in (None, "") and old[(c["name"], c.get("domain"), c.get("path"))] == c.get("value")})


def cookie_flag_issues(cookies, https: bool):
    """[{name, domain, issues}] for session cookies without Secure (over https), HttpOnly, or with SameSite=None."""
    out = []
    for c in session_cookies(cookies):
        issues = []
        if https and not c.get("secure"):
            issues.append("sin Secure")
        if not c.get("httpOnly"):
            issues.append("sin HttpOnly")
        if str(c.get("sameSite", "")).lower() == "none":
            issues.append("SameSite=None")
        if issues:
            out.append({"name": c["name"], "domain": c.get("domain", ""), "issues": issues})
    return out


def jwt_claims(token: str):
    """(header, payload) of a JWT without verifying it (only its declared algorithm and times are read); None if not a JWT."""
    import base64
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        dec = [json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))) for p in parts[:2]]
    except ValueError:
        return None
    return dec[0], dec[1]


def token_summary(tokens):
    """Lifetime (exp - iat) and algorithm of each distinct bearer JWT seen; the token itself is never returned."""
    seen, out = set(), []
    for t in tokens:
        if t in seen:
            continue
        seen.add(t)
        claims = jwt_claims(t)
        if not claims:
            continue
        header, payload = claims
        life = payload.get("exp") - payload.get("iat") if isinstance(payload.get("exp"), (int, float)) and isinstance(payload.get("iat"), (int, float)) else None
        out.append({"alg": str(header.get("alg", "")), "lifetime_s": life, "has_exp": "exp" in payload, "sample": mask(t)})
    return out


def response_recorder(responses, pii, bearers, authed_gets):
    """Playwright `response` handler: statuses, bearer tokens sent, authenticated JSON GETs, and (masked) personal data in JSON bodies."""
    def on_response(r):
        try:
            ct = r.headers.get("content-type", "")
            entry = {"url": r.url.split("?")[0][:300], "status": r.status, "method": r.request.method}
            responses.append(entry)
            auth = r.request.headers.get("authorization", "")
            if auth.lower().startswith("bearer "):
                bearers.append(auth[7:].strip())
            if r.request.method == "GET" and 200 <= r.status < 300 and "json" in ct:
                authed_gets.append({"url": r.url, "authorization": auth})
            if r.status < 400 and "json" in ct:
                body = r.text()[:300000]
                for kind, rx in (("CURP", CURP), ("RFC", RFC), ("EMAIL", EMAIL)):
                    found = rx.findall(body)
                    if found:
                        e = pii.setdefault((entry["url"], kind), {"url": entry["url"], "kind": kind, "count": 0, "sample": mask(found[0])})
                        e["count"] += len(found)
        except Exception as exc:
            _worker_logger.debug("Response body skipped (%s): %s", getattr(r, "url", "?"), exc)
    return on_response


def log_in(page, ctx, cfg, out):
    """Fill and submit the login form; record whether it worked and the session-cookie checks (fixation, attributes)."""
    try:
        page.goto(cfg["login_url"], wait_until="networkidle", timeout=45000)
        before_login = ctx.cookies()
        us = cfg.get("user_selector") or "input[type=email], input[name*=user i], input[name*=correo i], input[name*=login i], input[type=text]"
        ps = cfg.get("pass_selector") or "input[type=password]"
        page.locator(us).first.fill(cfg["username"], timeout=15000)
        page.locator(ps).first.fill(cfg["password"], timeout=15000)
        sub = cfg.get("submit_selector") or "button[type=submit], button:has-text('Iniciar'), button:has-text('Entrar'), button:has-text('Login'), input[type=submit]"
        page.locator(sub).first.click(timeout=15000)
        page.wait_for_load_state("networkidle", timeout=30000)
        page.wait_for_timeout(int(cfg.get("wait_ms", 1500)))
        out["login_ok"] = page.locator("input[type=password]").count() == 0
        out["after_login_url"] = page.url
        if out["login_ok"]:
            after_login = ctx.cookies()
            out["session"]["fixation"] = fixation(before_login, after_login)
            out["session"]["cookie_issues"] = cookie_flag_issues(after_login, page.url.startswith("https://"))
    except Exception as e:
        out["errors"].append(f"login: {type(e).__name__}: {str(e)[:200]}")


def browse_and_check(p, ctx, page, cfg, out, bearers, authed_gets):
    """Visit the routes, list JWTs left in web storage, summarise the bearer tokens, and run the logout check."""
    for route in cfg.get("routes", [])[:25]:
        try:
            page.goto(route, wait_until="networkidle", timeout=30000)
            page.wait_for_timeout(int(cfg.get("wait_ms", 1500)))
        except Exception as e:
            out["errors"].append(f"route {route}: {type(e).__name__}: {str(e)[:150]}")
    try:
        for area in ("localStorage", "sessionStorage"):
            for k in page.evaluate(f"() => Object.keys({area})"):
                if JWT.search(page.evaluate(f"(k) => {area}.getItem(k)", k) or ""):
                    out["storage"].append({"area": area, "key": k})
    except Exception as e:
        out["errors"].append(f"storage: {type(e).__name__}")
    out["session"]["tokens"] = token_summary(bearers)
    if cfg.get("idle_minutes"):                           # a separate run: the idle probe needs a live session, the logout check ends it
        try:
            out["session"]["idle"] = check_idle(p, ctx, page, cfg, authed_gets)
        except Exception as e:
            out["session"]["idle"] = {"tested": False, "why": f"la prueba de inactividad falló: {type(e).__name__}"}
            out["errors"].append(f"idle: {type(e).__name__}: {str(e)[:150]}")
        return
    try:
        out["session"]["logout"] = check_logout(p, ctx, page, cfg, authed_gets)
    except Exception as e:
        out["session"]["logout"] = {"tested": False, "why": f"la prueba de cierre de sesión falló: {type(e).__name__}"}
        out["errors"].append(f"logout: {type(e).__name__}: {str(e)[:150]}")


def main():
    from playwright.sync_api import sync_playwright
    cfg = json.load(sys.stdin)
    out = {"login_ok": False, "login_url": cfg["login_url"], "console": [], "responses": [], "pii": [], "storage": [], "errors": [],
           "session": {"fixation": [], "cookie_issues": [], "tokens": [], "logout": {"tested": False, "why": ""}}}
    console, responses, pii, bearers, authed_gets = [], [], {}, [], []
    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--no-sandbox"])
        ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 1366, "height": 900})
        page = ctx.new_page()
        page.on("console", lambda m: console.append({"type": m.type, "text": m.text[:600], "url": page.url}))
        page.on("pageerror", lambda e: out["errors"].append(str(e)[:300]))
        page.on("response", response_recorder(responses, pii, bearers, authed_gets))
        log_in(page, ctx, cfg, out)
        if out["login_ok"]:
            browse_and_check(p, ctx, page, cfg, out, bearers, authed_gets)
        browser.close()
    for c in console:
        t = c["text"]
        j, b = JWT.search(t), BEARER.search(t)
        c["secret"] = mask((j or b).group(0)) if (j or b) else None
        c["text"] = JWT.sub(lambda m: mask(m.group(0)), BEARER.sub("Bearer ***", t))[:300]
    out["console"] = [c for c in console if c["type"] in ("error", "warning") or c["secret"]][:200]
    out["console_total"] = len(console)
    out["responses"] = responses[:2000]
    out["pii"] = list(pii.values())
    print(json.dumps(out))


def refused(status: int) -> bool:
    """A request without a valid session is refused: 401/403 or a redirect (to the login page)."""
    return status in (401, 403) or 300 <= status < 400

def is_app_request(g, app_host: str) -> bool:
    """A GET belongs to the application when it goes to the page's host, or when it carried the application's bearer token (an SPA whose
    API lives on another host, e.g. fe-x.example and be-x.example). Third-party calls carry neither and are never replayed."""
    from urllib.parse import urlparse
    return urlparse(g["url"]).netloc == app_host or str(g.get("authorization", "")).lower().startswith("bearer ")

def pick_candidate(p, page, authed_gets):
    """The most recent JSON GET of the application (see is_app_request) that is refused WITHOUT the session."""
    from urllib.parse import urlparse
    app_host = urlparse(page.url).netloc
    for g in reversed(authed_gets):
        if not is_app_request(g, app_host):
            continue
        anon = p.request.new_context(ignore_https_errors=True)
        try:
            status = anon.get(g["url"], max_redirects=0, timeout=15000).status
        finally:
            anon.dispose()
        if refused(status):
            return g
    return None

def replay_status(p, state, candidate) -> int:
    """Replay the candidate GET with a saved storage state (cookies) and the Authorization header it carried."""
    headers = {"authorization": candidate["authorization"]} if candidate["authorization"] else {}
    replay = p.request.new_context(ignore_https_errors=True, storage_state=state, extra_http_headers=headers)
    try:
        return replay.get(candidate["url"], max_redirects=0, timeout=15000).status
    finally:
        replay.dispose()

NO_CANDIDATE = ("ninguna petición GET de la aplicación (a su propio host o con su token Bearer) necesitaba la sesión: "
                "todas respondían sin ella")

def check_idle(p, ctx, page, cfg, authed_gets):
    """Idle-timeout probe (opt-in, cfg idle_minutes > 0): leave the page (about:blank stops the application's own timers and polling, as a
    closed or forgotten tab would), send NOTHING for idle_minutes, then replay one authenticated GET with the cookies/token of that moment.
    It must be refused. The replay is the only request after the wait, so it cannot have kept the session alive."""
    minutes = float(cfg.get("idle_minutes") or 0)
    candidate = pick_candidate(p, page, authed_gets)
    if candidate is None:
        return {"tested": False, "why": NO_CANDIDATE}
    state = ctx.storage_state()
    page.goto("about:blank")
    page.wait_for_timeout(int(minutes * 60000))
    status = replay_status(p, state, candidate)
    return {"tested": True, "minutes": minutes, "url": candidate["url"].split("?")[0][:300], "status_after_idle": status,
            "expired": refused(status)}

def check_logout(p, ctx, page, cfg, authed_gets):
    """Log out, then replay one authenticated GET with the OLD cookies/token: it must be refused (401/403 or a redirect to login)."""
    old_state = ctx.storage_state()
    candidate = pick_candidate(p, page, authed_gets)
    if candidate is None:
        return {"tested": False, "why": NO_CANDIDATE}
    selector = cfg.get("logout_selector")
    clicked = False
    for sel in ([selector] if selector else []) + list(LOGOUT_SELECTORS):
        loc = page.locator(sel)
        if loc.count() and loc.first.is_visible():
            loc.first.click(timeout=10000)
            clicked = True
            break
    if not clicked:
        return {"tested": False, "why": "no se encontró el control para cerrar sesión (texto «Cerrar sesión», «Salir», «Logout» o «Sign out»)"}
    try:
        page.wait_for_load_state("networkidle", timeout=30000)
    except Exception as exc:
        _worker_logger.debug("logout navigation did not settle: %s", exc)
    status = replay_status(p, old_state, candidate)
    return {"tested": True, "url": candidate["url"].split("?")[0][:300], "status_after_logout": status, "invalidated": refused(status)}


if __name__ == "__main__":
    main()
