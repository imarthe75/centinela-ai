---
name: estandares-desarrollo-org
description: "Estándares obligatorios de desarrollo para todos los proyectos org — código real, documentación (código, OpenAPI, base de datos), seguridad verificada, base de datos con auditoría, reglas por lenguaje (Java/Spring Boot, Angular/TypeScript, Python, SQL) y evidencia CMMI/ISO — con la skill que aplica en cada caso y plantillas AGENTS.md/CLAUDE.md para la raíz del proyecto. Cárgala junto con reglas-globales-org al iniciar trabajo en un proyecto."
---

# Estándares de desarrollo org

Aplican a todo proyecto de la empresa. Base de arranque: el Starter de GitLab (`starters/`). Escáner de seguridad: Centinela (consulta previa
con `preflight`, corrección regla por regla en `prevencion-hallazgos-seguridad-calidad`). Auditoría de base de datos: Estándar de auditoría org
(`postgres-audit`). Metodología de entregables: the organization (CMMI V3.0), skills `generador-entregables-ca` (v4.9.0) y `resident-entregables-ca`; reglas de negocio de los módulos del CORE en `reglas-negocio-core-starter`.

## Obligatorio en todo cambio
| Tema | Regla mínima | Detalle |
|---|---|---|
| Código real | Sin datos simulados, maquetas, `TODO` ni funciones vacías en el código de la aplicación; mocks solo en pruebas | `reglas-globales-org` §2.1 |
| Documentación | Javadoc/TSDoc/docstring en API pública; OpenAPI completo en cada endpoint; `COMMENT ON` en BD; README por módulo; ADR por decisión | `documentacion-codigo-y-api` |
| Seguridad | Secretos fuera del código; autenticación OIDC; autorización en cada endpoint; validación de entrada; errores sin fuga; cero hallazgos nuevos de Centinela | `backend-seguridad`, `frontend-auth-oidc`, `clean-code-contract`, `prevencion-hallazgos-seguridad-calidad` |
| Base de datos | Migraciones idempotentes; PK `uuidv7()`; `timestamptz`, `jsonb`, `numeric`; columnas y triggers de auditoría | `database-liquibase-postgresql`, `postgres-audit` |
| Pruebas | Caso positivo y negativo por regla; 401/403/409 en API; contra servicios reales desechables | `test-driven-development`, `backend-pruebas-unitarias`, `generacion-pruebas-servicios` |
| Proceso | Requisito trazable, MR revisado por otra persona, CI en verde, tags, ADR | `cumplimiento-cmmi-iso` |
| Entrega | Estado honesto con evidencia ejecutada | `verification-before-completion` |

## Qué skill cargar según la tarea
| Tarea | Skills |
|---|---|
| Endpoint o módulo Spring Boot | `backend-base-spring`, `backend-modulo-crud` / `backend-endpoint-paginado`, `backend-soporte-api`, `backend-persistencia-jpa`, `documentacion-codigo-y-api` |
| Pantalla Angular | `primeng21-expert` (tabla de ruteo), `generacion-componentes-ts`/`-html`, `generacion-servicios`, `frontend-heuristicas-usabilidad` |
| Migración SQL | `database-liquibase-postgresql`, `postgres-audit` |
| Pruebas | `backend-pruebas-unitarias`, `bdd-spec-driven-development`, `bdd-frontend-playwright`, `generacion-pruebas-servicios` |
| Cualquier código, configuración, SQL, Dockerfile o pipeline | `prevencion-hallazgos-seguridad-calidad` (reglas del escáner y lista de chequeo antes de entregar) |
| Plan o cambio grande | `blueprint`, `writing-plans`, `preflight` |
| Consolidar una auditoría de seguridad o verificar un cierre | `triage-findings`, `consolidacion-auditorias-seguridad` |
| Requerimientos, diseño funcional, pruebas/UAT o ticket de soporte | `metodologia-ca` (Manual v3.7 y guías) |
| Entregable de metodología the organization | `generador-entregables-ca` (genera el `.docx`), `resident-entregables-ca` (evidencia de Centinela) |
| Módulo del CORE/Starter (usuarios, roles, menús, folios, bitácora, correos, citas…) | `reglas-negocio-core-starter` |
| Error o prueba que falla | `systematic-debugging` |

Reglas por lenguaje y comunes: `rules/` del kit (`rules/java`, `rules/angular`, `rules/typescript`, `rules/python`, `rules/postgres`,
`rules/common`). Lo que Centinela detecta y cómo corregirlo: `prevencion-hallazgos-seguridad-calidad`.

## Términos genéricos y su equivalente en org
Las skills, reglas y subagentes que vienen de resident-agent-os usan términos neutros. En un proyecto org significan:
| Término en las skills | En org |
|---|---|
| plantilla base (Java, Angular) | Starter de GitLab: `starters/starter-backend` y `starters/starter-frontend`, rama `desarrollo` |
| proveedor OIDC, proveedor de identidad | Authentik |
| escáner, escáner de seguridad | Centinela (consulta previa con `preflight`; criterio de aceptación en `rules/centinela/rules.md`) |
| ejecutor de pruebas funcionales contra el ambiente desplegado | centinela-smart-tests |
| tablero o escáner que lee reportes de CI | Centinela, pestaña «Pruebas funcionales → Reportes de CI» (`ci-report` de centinela-smart-tests) |
| generador de UUIDv7 del proyecto | `IdGenerator.newId()` del Starter |
| utilidad única de escape para `LIKE` | `LikeUtils.escapeLike` del Starter |
| conversión de entidad a respuesta | método estático `from<Entidad>()` en el `record` de respuesta (el Starter no usa MapStruct) |
| paquete `com.<organizacion>.<proyecto>` o `com.ejemplo.app` | `com.org.<proyecto>` |
| variable del secreto M2M (`OIDC_M2M_CLIENT_SECRET`) | `AUTHENTIK_M2M_CLIENT_SECRET` |
| bitácora con integridad verificable | skill `secure-forensic-audit` |
| patrones de módulos viejos que no se copian | los del módulo `roles` del Starter (lista en `modulo-x-starter`) |
| estándar de auditoría de la base | Estándar de auditoría org (`postgres-audit`) |
| metodología y entregables | `metodologia-ca` y `generador-entregables-ca` |
| flujo genérico de especificación (`changes/`) | `/spec` con `sdd-org` (`docs/specs/<slug>/`) |
| catálogo de reglas de negocio de la plantilla base | `reglas-negocio-core-starter` (CORE/Starter) |
| evidencia medida para los entregables | `resident-entregables-ca` (artefactos `ART-*` y API de Centinela) |
| arquitectura de temas del frontend | `theming-architecture` (presets institucionales del Starter) |

Qué skill org especializa a qué pieza genérica: `KIT_MANIFEST.json` del kit (`specializes`).

## Kit de agente
El kit (zip que publica Centinela) trae `AGENTS.md`, `CLAUDE.md`, `rules/`, `agents/`, `contexts/`, `commands/`, `templates/`,
`verifiers/`, `scripts/` y `.claude/settings.json` para la raíz del proyecto, y estas skills para `.claude/skills/` o `.agents/skills/`. Su
`README.md` dice qué copiar y qué usa cada rol. `AGENTS.md` enumera las carpetas: un agente que lo lee encuentra el resto.
