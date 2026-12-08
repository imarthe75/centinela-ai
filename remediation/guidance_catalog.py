"""Catálogos deterministas de guías de remediación (extraído de remediation/heuristics.py, ADR-0027)."""


ZAP_HEADER_FIXES = [
    ("x-content-type-options", 'add_header X-Content-Type-Options "nosniff" always;',
     "Cabecera X-Content-Type-Options ausente",
     "El navegador puede interpretar (MIME-sniff) una respuesta como un tipo de contenido distinto al declarado, habilitando ataques de XSS vía archivos disfrazados."),
    ("strict-transport-security", 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
     "Cabecera HSTS (Strict-Transport-Security) ausente",
     "Sin HSTS, un atacante en la misma red puede forzar un downgrade a HTTP y interceptar tráfico (ataque de tipo SSL stripping)."),
    ("x-frame-options", 'add_header X-Frame-Options "SAMEORIGIN" always;',
     "Cabecera X-Frame-Options ausente (clickjacking)",
     "El sitio puede ser embebido en un iframe de un dominio malicioso, permitiendo ataques de clickjacking sobre usuarios autenticados."),
    ("anti-clickjacking", 'add_header X-Frame-Options "SAMEORIGIN" always;',
     "Falta protección anti-clickjacking",
     "El sitio puede ser embebido en un iframe de un dominio malicioso, permitiendo ataques de clickjacking sobre usuarios autenticados."),
    ("content security policy", 'add_header Content-Security-Policy "default-src \'self\'" always;',
     "Content-Security-Policy ausente",
     "Sin CSP, el navegador no tiene una segunda barrera contra XSS -- un script inyectado se ejecuta sin restricción de origen."),
    ("csp header not set", 'add_header Content-Security-Policy "default-src \'self\'" always;',
     "Content-Security-Policy ausente",
     "Sin CSP, el navegador no tiene una segunda barrera contra XSS -- un script inyectado se ejecuta sin restricción de origen."),
    ("x-powered-by", 'proxy_hide_header X-Powered-By;',
     "Fuga de información vía cabecera X-Powered-By",
     "Revela el framework/tecnología backend exacta, facilitando a un atacante buscar CVEs específicos de esa versión."),
    ('"server" http response header', 'server_tokens off;',
     "Fuga de versión de servidor vía cabecera Server",
     "Revela la versión exacta del servidor web, facilitando a un atacante buscar CVEs específicos de esa versión."),
    ("cache-control", 'add_header Cache-Control "no-store, max-age=0" always;',
     "Directivas Cache-Control insuficientes",
     "Contenido potencialmente sensible puede quedar cacheado en proxies intermedios o en el navegador de un usuario compartido."),
    ("permissions-policy", 'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;',
     "Cabecera Permissions-Policy ausente",
     "El sitio no restringe explícitamente el acceso a APIs sensibles del navegador (cámara, micrófono, geolocalización) si un script es comprometido."),
    ("referrer-policy", 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
     "Cabecera Referrer-Policy ausente",
     "URLs internas (potencialmente con tokens o rutas sensibles) pueden filtrarse al sitio de destino vía el header Referer en enlaces salientes."),
]


def match_zap_header_entry(vuln):
    """Returns the matched (needle, directive, name, risk) tuple for this ZAP finding, or None."""
    desc = str(vuln.get('description', '')).lower()
    for entry in ZAP_HEADER_FIXES:
        if entry[0] in desc:
            return entry
    return None


def generate_zap_header_fix(vuln):
    """
    Builds a real, idempotent nginx security-header remediation script for the standard
    server-wide ZAP header findings. Returns None if this specific finding's type doesn't
    match a known directive (caller should fall back to an honest "manual review" message
    rather than a fake generic script).
    """
    desc = str(vuln.get('description', '')).lower()
    directive = None
    for needle, fix, _name, _risk in ZAP_HEADER_FIXES:
        if needle in desc:
            directive = fix
            break
    if not directive:
        return None

    asset = str(vuln.get('asset_name', 'INFRASTRUCTURE-HOST'))
    ep = str(vuln.get('endpoint', '0.0.0.0'))
    cve = str(vuln.get('cve_id', 'ZAP-FINDING'))
    verify_host = ep if ep.startswith("http") else f"https://{ep}"

    return f"""#!/bin/bash
# Script de Remediación Automática - Centinela AI
# Host: {asset} ({ep})
# Vulnerabilidad / Regla: {cve}
set -e
echo '🔒 Aplicando cabecera de seguridad HTTP faltante en {asset} ({ep})...'

SNIPPET_REL=/etc/nginx/conf.d/99-centinela-security-headers.conf
DIRECTIVE='{directive}'
NGINX_CONTAINER=""

verify() {{
    echo '✅ Verificando que la cabecera esté presente en una respuesta real...'
    sleep 1
    curl -sk -D - -o /dev/null "{verify_host}" | grep -qi "$(echo "$DIRECTIVE" | cut -d' ' -f2)" \\
        && echo '✅ Verificación exitosa: la cabecera ahora está presente.' \\
        || echo '⚠️ No se pudo confirmar la cabecera en la respuesta -- revisar manualmente (puede que otro vhost/proxy distinto esté sirviendo esta URL específica).'
}}

if command -v nginx >/dev/null 2>&1; then
    echo 'ℹ️ nginx detectado directamente en el host.'
    sudo mkdir -p /etc/nginx/conf.d
    sudo touch "$SNIPPET_REL"
    if sudo grep -qF "$DIRECTIVE" "$SNIPPET_REL" 2>/dev/null; then
        echo "ℹ️ La directiva ya estaba presente (idempotente, nada que hacer)."
    else
        echo "$DIRECTIVE" | sudo tee -a "$SNIPPET_REL" > /dev/null
        echo "✏️ Directiva agregada a $SNIPPET_REL"
    fi
    sudo nginx -t
    sudo systemctl reload nginx 2>/dev/null || sudo nginx -s reload
    verify
    exit 0
fi

if command -v docker >/dev/null 2>&1; then
    NGINX_CONTAINER=$(sudo docker ps --format '{{{{.Names}}}} {{{{.Image}}}}' 2>/dev/null | grep -i nginx | head -1 | awk '{{print $1}}')
    if [ -n "$NGINX_CONTAINER" ]; then
        echo "ℹ️ nginx no está en el host, pero se encontró el contenedor '$NGINX_CONTAINER' corriendo esa imagen."

        if sudo docker exec "$NGINX_CONTAINER" sh -c "touch $SNIPPET_REL" 2>/dev/null; then
            if sudo docker exec "$NGINX_CONTAINER" grep -qF "$DIRECTIVE" "$SNIPPET_REL" 2>/dev/null; then
                echo "ℹ️ La directiva ya estaba presente (idempotente, nada que hacer)."
            else
                sudo docker exec -i "$NGINX_CONTAINER" sh -c "echo '$DIRECTIVE' >> $SNIPPET_REL"
                echo "✏️ Directiva agregada a $SNIPPET_REL dentro del contenedor."
            fi
        else
            echo "ℹ️ $SNIPPET_REL es de solo lectura dentro del contenedor -- buscando la ruta real en el host..."
            HOST_CONFD=$(sudo docker inspect "$NGINX_CONTAINER" --format '{{{{range .Mounts}}}}{{{{if eq .Destination "/etc/nginx/conf.d"}}}}{{{{.Source}}}}{{{{end}}}}{{{{end}}}}')
            if [ -z "$HOST_CONFD" ]; then
                echo "⚠️ No se pudo determinar la ruta real de /etc/nginx/conf.d en el host. Acción manual requerida: agregar '$DIRECTIVE' a la configuración de $NGINX_CONTAINER."
                exit 1
            fi
            HOST_SNIPPET="$HOST_CONFD/99-centinela-security-headers.conf"
            sudo touch "$HOST_SNIPPET"
            if sudo grep -qF "$DIRECTIVE" "$HOST_SNIPPET" 2>/dev/null; then
                echo "ℹ️ La directiva ya estaba presente en $HOST_SNIPPET (idempotente, nada que hacer)."
            else
                echo "$DIRECTIVE" | sudo tee -a "$HOST_SNIPPET" > /dev/null
                echo "✏️ Directiva agregada a $HOST_SNIPPET (ruta real en el host, visible dentro del contenedor vía bind mount)."
            fi
        fi

        echo '🔍 Validando configuración de nginx...'
        sudo docker exec "$NGINX_CONTAINER" nginx -t
        echo '🔄 Recargando nginx...'
        sudo docker exec "$NGINX_CONTAINER" nginx -s reload
        verify
        exit 0
    fi
fi

echo "⚠️ No se encontró nginx en el host ni en un contenedor Docker. Acción manual requerida: agregar la directiva '$DIRECTIVE' en la configuración del reverse proxy o del servidor de aplicaciones correspondiente."
exit 1
"""


def _authz_fix_guidance(cve_u: str):
    """Real, mechanical fix guidance per AUTHZ-* family."""
    if cve_u.startswith('AUTHZ-INCONSISTENT-FAMILY'):
        return (
            "Escalación de privilegios -- endpoint de identidad sin control de rol",
            "Un endpoint que administra identidad (usuarios/roles/permisos) solo exige sesión "
            "iniciada mientras endpoints hermanos exigen rol admin -- cualquier cuenta autenticada "
            "sin privilegios llega a una función administrativa (el patrón del retest de proyecto-k, "
            "cuenta user-nonadmin: 403->200 por manipulación de respuesta).",
            "Añadir la regla de rol que falta ANTES del catch-all `.antMatchers(\"/v1/**\").authenticated()`, "
            "o -mejor- una anotación a nivel de método.",
            '.antMatchers("/v1/usr/**").access("@roleSecurity.isAdmin(authentication)")\n'
            '// o: @PreAuthorize("hasRole(\'ADMIN\')") sobre el método del controlador'
        )
    if cve_u.startswith('AUTHZ-PERMITALL-WRITE'):
        return (
            "Operación de escritura pública (permitAll)",
            "Un verbo POST/PUT/DELETE queda cubierto por una regla permitAll() -- cualquiera sin "
            "autenticarse puede invocarlo.",
            "Cambiar la decisión de la regla o sacar el endpoint del bloque permitAll.",
            '.antMatchers(HttpMethod.POST, "/ruta/afectada").authenticated()   // o .access("...isAdmin...")'
        )
    if cve_u.startswith('AUTHZ-ONLY-AUTHENTICATED-WRITE'):
        return (
            "Escritura sensible sin verificación de rol",
            "El endpoint muta datos sensibles y solo exige .authenticated(); falta el chequeo de rol.",
            "Añadir rol en la regla de URL o @PreAuthorize en el método.",
            '@PreAuthorize("hasRole(\'ADMIN\')")   // o hasAnyRole(\'ADMIN\',\'GESTOR\') según el negocio'
        )
    if cve_u.startswith('AUTHZ-CLIENT-SIDE-ONLY') or cve_u.startswith('AUTHZ-CLIENT-SIDE-UI-GATE') or cve_u.startswith('AUTHZ-ADMIN-BUNDLE-EXPOSED'):
        return (
            "Módulo/función administrativa protegida solo en el cliente",
            "La ruta/función admin se protege únicamente con un guard o *ngIf de Angular; el backend "
            "no verifica rol -- interceptar y reescribir la respuesta (403->200) la habilita igual. CWE-602.",
            "El guard del front puede quedarse por UX, pero el control real debe estar en el backend: "
            "cada endpoint que consume el módulo/función admin necesita @PreAuthorize o regla de rol.",
            '@PreAuthorize("hasRole(\'ADMIN\')")   // en CADA endpoint que consume el módulo admin, no solo algunos'
        )
    if cve_u.startswith('AUTHZ-CSRF-DISABLED'):
        return (
            "Protección CSRF deshabilitada",
            "Protección CSRF deshabilitada en la configuración de seguridad; si la app usa cookie de sesión o form-login, "
            "queda expuesta a CSRF (aceptable solo si TODO el acceso es Bearer token en cabecera).",
            "Si el API es 100% stateless, forzar STATELESS y documentarlo; si usa sesión, reactivar CSRF.",
            'http.sessionManagement().sessionCreationPolicy(SessionCreationPolicy.STATELESS);\n'
            '// o: http.csrf().csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse());'
        )
    if cve_u.startswith('AUTHZ-IDOR-PARAM-REVIEW') or cve_u.startswith('AUTHZ-DAST-IDOR'):
        return (
            "Posible IDOR / BOLA -- id del sujeto en la ruta",
            "El endpoint recibe el id del sujeto como parámetro de ruta con solo .authenticated(); "
            "sin comprobación de pertenencia, un usuario lee/modifica datos de otro cambiando el id.",
            "Comprobar en el servicio que el recurso pertenece a quien lo pide.",
            'if (!idToken.equals(idUsuarioRuta) && !esAdmin())\n'
            '    return new ResponseEntity<>(HttpStatus.FORBIDDEN);'
        )
    if cve_u.startswith('AUTHZ-NAMESPACE-GAP'):
        return (
            "Prefijo de rutas sin cobertura de seguridad",
            "Los antMatchers cubren un prefijo (p.ej. /v1/**) pero hay controladores o llamadas del "
            "front bajo otro (/api/**) sin regla -- un rewrite de proxy evita el control de acceso.",
            "Unificar el prefijo o añadir un catch-all defensivo.",
            '.anyRequest().authenticated();   // red de seguridad final, además de cubrir el prefijo faltante'
        )
    if cve_u.startswith('AUTHZ-NO-METHOD-AUTHZ') or cve_u.startswith('AUTHZ-PREAUTHORIZE-COMMENTED-OUT'):
        return (
            "Endpoint sin autorización por método (@PreAuthorize)",
            "El proyecto decide la autorización por permiso en cada método, pero este endpoint no la exige: "
            "cualquier usuario con un token válido, aunque no tenga el permiso, puede ejecutarlo.",
            "Añadir `@PreAuthorize(\"hasAuthority('<RECURSO>_<ACCION>')\")` igual que el resto del controlador, "
            "darlo de alta en el catálogo de permisos y cubrirlo con una prueba de 403. Si la anotación estaba "
            "comentada, reactivarla.",
            '@PreAuthorize("hasAuthority(\'RECURSO_ACCION\')")   // ajustar al permiso real del catálogo'
        )
    if cve_u.startswith('AUTHZ-PUBLIC-SENSITIVE-READ'):
        return (
            "Lectura pública de datos de identidad/permisos",
            "Un GET sin autenticación expone usuarios, roles o privilegios y facilita la escalada de privilegios.",
            "Quitar la ruta de las reglas `permitAll()` y exigir autenticación + `@PreAuthorize` con el permiso de consulta.",
            '// SecurityConfig: eliminar .requestMatchers("<ruta>").permitAll() y proteger con @PreAuthorize'
        )
    if cve_u.startswith('AUTHZ-TEST-ENDPOINT-EXPOSED'):
        return (
            "Controlador de prueba desplegado en producción",
            "Un controlador de ejemplo/prueba dentro de src/main se publica con la aplicación y amplía la superficie de ataque.",
            "Moverlo a src/test o limitarlo con `@Profile(\"dev\")`/`@ConditionalOnProperty`, y verificar que ningún cliente lo use.",
            '@Profile("dev")   // sobre la clase del controlador'
        )
    if cve_u.startswith('AUTHZ-NO-RULE') or cve_u.startswith('AUTHZ-NO-METHOD-ANNOTATIONS'):
        return (
            "Endpoint sin autorización definida / autorización frágil por lista de URLs",
            "Sin regla de URL ni anotación de método, la autorización real depende del orden de "
            "filtros o queda indefinida.",
            "Añadir una regla explícita o anotación de método; considerar "
            "@EnableGlobalMethodSecurity(prePostEnabled = true) para defensa en profundidad.",
            '@PreAuthorize("isAuthenticated()")   // punto de partida mínimo, ajustar el rol real requerido'
        )
    if cve_u.startswith('AUTHZ-DAST-BROKEN-FUNCTION-LEVEL'):
        return (
            "Escalación de privilegios confirmada en vivo (rol no-admin obtuvo 2xx)",
            "La sonda autenticada multi-rol reprodujo el acceso real de un rol sin privilegios a un "
            "endpoint solo-admin -- no es una sospecha estática, es la explotación confirmada.",
            "La corrección va en el código del repositorio (regla de rol faltante), no en este host -- "
            "ver el hallazgo AUTHZ-INCONSISTENT-FAMILY correspondiente en el repositorio de origen.",
            None
        )
    if cve_u.startswith('AUTHZ-DAST-DENY-LEAKS-BODY'):
        return (
            "Un 401/403 todavía devuelve el cuerpo con datos",
            "Habilita el bypass exacto del retest de proyecto-k: reescribir solo la línea de estado "
            "(403->200) ya expone datos que el servidor de hecho envió.",
            "Asegurar que el filtro de autorización corte la respuesta ANTES de serializar el cuerpo, "
            "no solo cambie el código de estado.",
            None
        )
    if cve_u.startswith('AUTHZ-DAST-NO-CREDS'):
        return (
            "Sonda de autorización multi-rol no ejecutada (sin credenciales)",
            "Este motor confirma en vivo la escalación de privilegios pero necesita credenciales de "
            "al menos 2 roles distintos configuradas en Vault para poder correr.",
            "Aprovisionar credenciales en secret/<namespace>/authz/{activo} (ver DECISIONS/0005) -- no es "
            "una vulnerabilidad en sí, es un estado 'pendiente de configurar'.",
            None
        )
    return None


def _infra_hygiene_guidance(vuln):
    """Deterministic guidance for OS-patch, TLS, and PostgreSQL hardening finding families."""
    cve_u = str(vuln.get('cve_id', '')).upper()
    asset = str(vuln.get('asset_name', 'HOST'))
    ep = str(vuln.get('endpoint', ''))
    loc = str(vuln.get('url_path', '')) or ep
    hdr = f"#!/bin/bash\n# Centinela AI - {cve_u}\n# Host: {asset} ({ep})\nset -e\n"

    if cve_u == 'OS-PATCH-SECURITY-UPDATES-PENDING':
        script = hdr + (
            "# REQUIERE VENTANA DE MANTENIMIENTO: puede reiniciar servicios.\n"
            "if command -v apt-get >/dev/null 2>&1; then\n"
            "  sudo apt-get update\n  sudo unattended-upgrade -v || sudo apt-get -y upgrade\n"
            "elif command -v dnf >/dev/null 2>&1; then sudo dnf -y upgrade --security\n"
            "elif command -v yum >/dev/null 2>&1; then sudo yum -y update --security\n"
            "else echo 'Gestor de paquetes no soportado'; exit 1; fi\n"
            "echo '✅ Actualizaciones de seguridad aplicadas. Verifique si se requiere reinicio.'\n")
        return ("Actualizaciones de seguridad del sistema operativo pendientes",
                "Cada parche pendiente corresponde a una vulnerabilidad ya publicada y explotable en los paquetes del host.",
                "Aplicar las actualizaciones de seguridad en una ventana de mantenimiento y validar los servicios.", script, True)
    if cve_u == 'OS-REBOOT-REQUIRED':
        script = hdr + ("# Programa el reinicio a las 02:00 (cancelable con `shutdown -c`); no reinicia de inmediato.\n"
                        "sudo shutdown -r 02:00 'Reinicio programado por Centinela para activar parches del kernel'\n"
                        "echo '🕑 Reinicio programado a las 02:00.'\n")
        return ("Reinicio pendiente: parche del kernel no activo",
                "El host sigue ejecutando el kernel vulnerable hasta reiniciar, aunque el paquete corregido ya esté instalado.",
                "Reiniciar el host en una ventana de mantenimiento (script: reinicio programado, cancelable).", script, True)
    if cve_u == 'OS-AUTO-UPDATES-DISABLED':
        script = hdr + (
            "if command -v apt-get >/dev/null 2>&1; then\n"
            "  sudo apt-get install -y unattended-upgrades && sudo systemctl enable --now unattended-upgrades\n"
            "elif command -v dnf >/dev/null 2>&1; then\n"
            "  sudo dnf install -y dnf-automatic && sudo sed -i 's/^upgrade_type.*/upgrade_type = security/;s/^apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf && sudo systemctl enable --now dnf-automatic.timer\n"
            "else echo 'Configure actualizaciones automáticas manualmente'; exit 1; fi\n"
            "echo '✅ Actualizaciones automáticas de seguridad habilitadas.'\n")
        return ("Sin actualizaciones automáticas de seguridad",
                "Los parches dependen de intervención manual y se aplican tarde o nunca.",
                "Habilitar unattended-upgrades (Debian/Ubuntu) o dnf-automatic (RHEL) limitado a seguridad.", script, True)
    if cve_u == 'OS-PACKAGE-INDEX-STALE':
        script = hdr + "if command -v apt-get >/dev/null 2>&1; then sudo apt-get update; else sudo dnf -y makecache || sudo yum -y makecache; fi\necho '✅ Índice de paquetes actualizado.'\n"
        return ("Índice de paquetes desactualizado",
                "El host desconoce los parches recientes; el conteo de actualizaciones pendientes no es confiable.",
                "Refrescar el índice de paquetes y revisar la conectividad a los repositorios.", script, True)
    if cve_u == 'OS-EOL':
        msg = hdr + "echo '⚠️ Sistema operativo fuera de soporte: no existe un parche automático. Planifique migración/actualización de versión.'\nexit 1\n"
        return ("Sistema operativo fuera de soporte del fabricante",
                "Sin parches de seguridad nuevos: toda vulnerabilidad futura del sistema base permanecerá abierta.",
                "Migrar a una versión soportada (o contratar soporte extendido del fabricante) y reconstruir el servicio sobre ella.", msg, False)
    tls = {
        'TLS-NOT-ENABLED': ("Servicio expuesto solo por HTTP sin cifrar", "Credenciales y tokens de sesión viajan en texto claro y pueden ser interceptados o alterados en la red.", f"Publicar {loc} detrás de un reverse proxy con TLS (nginx `listen 443 ssl`) y redirigir HTTP a HTTPS."),
        'TLS-CERT-EXPIRED': ("Certificado TLS vencido", "Los clientes rechazan la conexión o aprenden a ignorar advertencias (habilita MITM).", f"Renovar el certificado de {loc} con la CA correspondiente y recargar el servicio."),
        'TLS-CERT-EXPIRING-SOON': ("Certificado TLS próximo a vencer", "Al vencer, el servicio dejará de ser confiable para los clientes.", f"Renovar el certificado de {loc} antes de su fecha de vencimiento y automatizar la renovación."),
        'TLS-CERT-WEAK-KEY': ("Certificado TLS con llave débil", "Una llave corta puede ser factorizada, permitiendo suplantar el servicio.", f"Emitir un nuevo certificado para {loc} con llave RSA >= 2048 (recomendado 3072) o ECDSA P-256."),
        'TLS-CERT-WEAK-SIGNATURE': ("Certificado TLS firmado con algoritmo roto (SHA-1/MD5)", "La firma puede falsificarse mediante colisiones.", f"Reemitir el certificado de {loc} firmado con SHA-256 o superior."),
        'TLS-CERT-SELF-SIGNED': ("Certificado TLS autofirmado", "Los clientes no pueden validar la identidad del servidor.", f"Emitir el certificado de {loc} desde la CA interna de la organización e instalar su cadena en los clientes."),
        'TLS-LEGACY-PROTOCOL-ENABLED': ("Protocolos TLS obsoletos habilitados (TLS 1.0/1.1/SSLv3)", "Vulnerables a ataques conocidos (BEAST, POODLE); PCI DSS los prohíbe.", f"Configurar `ssl_protocols TLSv1.2 TLSv1.3;` en el servidor/proxy de {loc} y recargar."),
        'TLS-WEAK-CIPHER-ENABLED': ("Suites de cifrado débiles habilitadas", "Permiten descifrar o degradar el tráfico protegido.", f"Restringir `ssl_ciphers` en {loc} a suites AEAD con ECDHE (p. ej. `ECDHE+AESGCM:ECDHE+CHACHA20`)."),
        'TLS-STATIC-RSA-KEX-ENABLED': ("Intercambio de llaves RSA estático (sin forward secrecy)", "Si la llave privada se compromete, el tráfico pasado grabado queda descifrable.", f"Reemplazar `ssl_ciphers HIGH:!aNULL:!MD5` en {loc} por una lista solo ECDHE (p. ej. `ECDHE+AESGCM:ECDHE+CHACHA20`)."),
    }
    pg = {
        'DB-AUTH-TRUST': ("PostgreSQL acepta conexiones sin contraseña (pg_hba.conf con 'trust')",
            "Cualquiera que alcance el puerto entra como cualquier rol existente, incluido el superusuario: lectura, alteración o borrado total de los datos.",
            f"En el servidor de {loc}: cambiar a `scram-sha-256` toda línea `trust` de pg_hba.conf que no sea `local` del administrador, ejecutar `SELECT pg_reload_conf();` y comprobar que pide contraseña."),
        'DB-AUTH-MD5': ("PostgreSQL autentica con MD5 (obsoleto en PostgreSQL 18)",
            "Los hashes MD5 de las contraseñas son débiles frente a ataques de diccionario si se filtran o se interceptan.",
            f"En {loc}: `password_encryption = scram-sha-256`, restablecer la contraseña de cada rol (para regenerar el hash en SCRAM), cambiar `md5` por `scram-sha-256` en pg_hba.conf y recargar."),
        'DB-AUTH-CLEARTEXT-PASSWORD': ("PostgreSQL pide la contraseña en texto claro",
            "La contraseña viaja tal cual; sin TLS, cualquiera en la red puede leerla.",
            f"En {loc}: cambiar el método `password` por `scram-sha-256` en pg_hba.conf y recargar."),
        'DB-TLS-BELOW-BASELINE': ("PostgreSQL acepta una versión de TLS por debajo de la línea base",
            "TLS 1.2 sigue siendo seguro si las suites son modernas, pero la línea base de la organización para PostgreSQL 18 es TLS 1.3.",
            f"En {loc}: `ssl_min_protocol_version = 'TLSv1.3'` en postgresql.conf y `SELECT pg_reload_conf();` (verificar antes que los clientes soporten TLS 1.3)."),
    }
    if cve_u in tls or cve_u in pg:
        riesgo, impacto, accion = tls.get(cve_u) or pg[cve_u]
        script = hdr + f"echo 'Sin automatización segura: {accion}'\nexit 1\n"
        return (riesgo, impacto, accion, script, False)
    return None


_GITLAB_HYGIENE_GUIDANCE = {
    'GITLAB-PROJECT-DEFAULT-BRANCH-UNPROTECTED': ("Rama por defecto sin protección en GitLab",
        "Cualquier Developer puede empujar directo o reescribir el historial de la rama productiva sin revisión, invalidando el control de cambios.",
        "En GitLab: Settings > Repository > Protected branches: proteger la rama por defecto (push: Maintainers, merge: Developers+Maintainers, sin force-push)."),
    'GITLAB-PROJECT-BRANCH-FORCE-PUSH': ("Force-push permitido en rama protegida",
        "El historial auditado puede reescribirse, borrando evidencia de cambios.", "Desactivar 'Allow force push' en la regla de la rama protegida."),
    'GITLAB-PROJECT-BRANCH-DEVELOPER-PUSH': ("Push directo permitido a Developers en la rama protegida",
        "Los cambios llegan a la rama principal sin Merge Request ni revisión por pares.", "Cambiar 'Allowed to push' a Maintainers y exigir Merge Request."),
    'GITLAB-PROJECT-PUBLIC-VISIBILITY': ("Repositorio con visibilidad excesiva",
        "El código fuente e historial (posibles secretos, lógica de negocio) es legible fuera del equipo del proyecto.", "Settings > General > Visibility: establecer 'Private' y otorgar acceso solo a los miembros del equipo."),
    'GITLAB-PROJECT-MR-NO-PIPELINE-GATE': ("Merge Requests integrables con pipeline fallido",
        "Código que no pasa pruebas ni escaneos puede llegar a la rama principal.", "Settings > Merge requests: activar 'Pipelines must succeed'."),
    'GITLAB-PROJECT-WEBHOOK-INSECURE': ("Webhook de GitLab inseguro",
        "El contenido del repositorio y eventos viajan sin cifrar o sin verificar el destino.", "Usar HTTPS con verificación de certificado y un secret token en el webhook."),
    'GITLAB-PROJECT-CI-VARIABLE-UNMASKED': ("Variable de CI con secreto sin enmascarar",
        "El valor puede quedar impreso en claro en los logs de los jobs.", "Settings > CI/CD > Variables: marcar la variable como 'Masked' (y 'Protected' si solo se usa en ramas protegidas)."),
    'GITLAB-PROJECT-CI-VARIABLE-UNPROTECTED': ("Variable secreta disponible en ramas no protegidas",
        "Cualquier rama o MR puede leer el secreto desde un job.", "Marcar la variable como 'Protected' para restringirla a ramas/tags protegidos."),
    'CICD-NO-PIPELINE': ("Proyecto sin pipeline de CI/CD",
        "No corre ningún control automático (pruebas, SAST, SCA) antes de integrar cambios.", "Crear `.gitlab-ci.yml` con etapas mínimas de build, test y escaneo de seguridad."),
    'CICD-CURL-PIPE-SHELL': ("Pipeline descarga y ejecuta código remoto sin verificar",
        "Si el origen se compromete, el runner ejecuta código del atacante con acceso a los secretos del pipeline.", "Descargar el script, verificar su checksum/firma y ejecutarlo después; o usar una imagen con la herramienta preinstalada."),
    'CICD-UNPINNED-IMAGE': ("Imagen de CI sin versión fija",
        "El build no es reproducible y una imagen alterada se ejecutaría con los secretos del pipeline.", "Fijar la imagen a una versión concreta (o a su digest `@sha256:`)."),
    'CICD-HARDCODED-SECRET': ("Secreto literal en .gitlab-ci.yml",
        "El secreto queda en el repositorio y en todo su historial.", "Mover el valor a variables de CI enmascaradas/protegidas, rotar el secreto expuesto y limpiar el historial si aplica."),
    'CICD-TLS-VERIFICATION-DISABLED': ("Pipeline con verificación TLS desactivada",
        "Las descargas del build pueden ser interceptadas o alteradas.", "Eliminar `-k`/`GIT_SSL_NO_VERIFY`/`strict-ssl false` e instalar la CA interna en la imagen del runner."),
    'CICD-DOCKER-PRIVILEGED': ("Contenedores privilegiados en el pipeline",
        "Un job comprometido obtiene acceso equivalente a root en el host del runner.", "Evitar `privileged: true`; usar builders sin privilegios (Kaniko/BuildKit rootless)."),
    'CICD-REMOTE-INCLUDE-INSECURE': ("Pipeline incluye definición remota por HTTP",
        "La definición del pipeline puede alterarse en tránsito.", "Usar `include: project:` con ref fija o HTTPS con verificación."),
    'CICD-UNTRUSTED-INPUT-INJECTION': ("Inyección de comandos en el pipeline por texto controlado por quien hace push",
        "Un nombre de rama o mensaje de commit preparado ejecuta comandos en el runner con los secretos del job.", "Pasar el valor como variable de entorno entre comillas (\"$VAR\") y nunca a `eval`, `sh -c` o similares."),
    'CICD-INPUT-INTERPOLATION-IN-SCRIPT': ("Entrada de componente pegada como texto en un script",
        "`$[[ inputs.* ]]` se sustituye antes de que el shell lea el script; un valor con `;` o `$(...)` se ejecuta.", "Usar `$[[ inputs.x | posix_escape ]]` o exponer la entrada como variable de entorno."),
    'CICD-INCLUDE-UNPINNED': ("Plantilla de CI incluida sin versión fija",
        "Un cambio en la rama por defecto del proyecto de plantillas altera este pipeline sin revisión aquí.", "Agregar `ref:` con un tag o un commit al `include: project:`."),
    'CICD-DEPENDENCY-INSTALL-NOT-FROZEN': ("Instalación de dependencias que ignora el lockfile",
        "El runner puede instalar versiones distintas a las probadas (incluida una versión comprometida recién publicada).", "Usar `npm ci` o `yarn install --frozen-lockfile` / `--immutable`."),
    'REPO-BINARY-ARTIFACT': ("Binario versionado en el repositorio",
        "No se puede revisar como código y puede contener cualquier cosa; si es una llave, está expuesta.", "Publicarlo en un repositorio de artefactos con versión y suma de verificación; si es una llave o certificado, retirarlo y rotarlo."),
    'SUPPLY-CHAIN-INSTALL-SCRIPT-RISKY': ("Script de instalación de npm que descarga o ejecuta código",
        "Corre en cada equipo de desarrollo y runner de CI que instala el proyecto, antes de cualquier revisión.", "Mover la descarga a un paso explícito con versión fija y verificación SHA-256, o eliminarla del script `postinstall`/`preinstall`."),
    'SUPPLY-CHAIN-DEPENDENCY-FROM-URL': ("Dependencia tomada de git o de una URL sin commit fijo",
        "El código detrás del nombre puede cambiar sin cambiar el manifiesto y ninguna base de avisos lo vigila.", "Publicar el paquete en el registro interno con versión, o fijar el commit completo (`#<sha de 40 caracteres>`)."),
    'SUPPLY-CHAIN-LOCKFILE-INSECURE-SOURCE': ("Lockfile que descarga paquetes por HTTP sin cifrar",
        "Un intermediario puede sustituir paquetes durante la instalación.", "Configurar el registro con `https://` y regenerar el lockfile."),
    'SUPPLY-CHAIN-POSSIBLE-TYPOSQUAT': ("Dependencia con nombre casi idéntico a un paquete popular",
        "Los nombres parecidos son la vía más común para distribuir paquetes maliciosos.", "Confirmar en el registro que es el paquete correcto (autor, descargas, repositorio); si era un error de escritura, corregir el nombre y revisar los equipos donde se instaló."),
    'REPO-BUILD-OUTPUT-COMMITTED': ("Salidas de compilación versionadas",
        "Pueden quedar desfasadas respecto al código fuente u ocultar cambios.", "Agregarlas a `.gitignore` y quitarlas del índice con `git rm -r --cached`."),
}


def _gitlab_hygiene_guidance(vuln):
    """Guidance-only (never auto-fixable by script) for the GitLab-config / CI families."""
    return _GITLAB_HYGIENE_GUIDANCE.get(str(vuln.get('cve_id', '')).upper())
