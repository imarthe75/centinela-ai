# Tareas: <slug>

> Fuente de verdad del estado. Una tarea se marca cerrada solo con la salida real de su prueba.

| ID | Requisito de origen | Tarea | Responsable | Archivos | Aceptación (y prueba) | Estado |
|---|---|---|---|---|---|---|
| T1 | RF-x CA1 | <descripción> | <agente o persona> | `<rutas>` | <criterio verificable> · `<prueba>` | ☐ |
| T2 | RF-x A1 | <descripción> | <agente o persona> | `<rutas>` | <criterio> · 403 sin privilegio | ☐ |

Estados: ☐ pendiente · ◐ en curso · ☑ verificada (con salida de prueba) · ✗ falló (con causa).

## Cierre obligatorio (lo ejecuta el agente; cada paso deja su reporte en `docs/specs/<slug>/reports/AAAA-MM-DD-<paso>.md`)
| ID | Paso | Evidencia | Estado |
|---|---|---|---|
| C1 | Pruebas enfocadas y suite completa contra una base desechable; ninguna prueba deja datos | `reports/…-pruebas.md` (comando y resumen N passed) | ☐ |
| C2 | Servicio levantado en local: cada endpoint que cambió con éxito y errores 400/401/403/404/409, deshaciendo lo que cree | `reports/…-servicio.md` | ☐ |
| C3 | Pruebas de interfaz (Playwright) si cambian pantallas | `reports/…-e2e.md` | ☐ |
| C4 | `python verifiers/run.py` (con `spec_traceability` y `observability_min`) y consulta a Centinela (`preflight`) | `reports/…-verificadores.md` | ☐ |
| C5 | `/adversarial` en otra sesión: APTO o APTO CON OBSERVACIONES | `reports/…-revision-adversaria.md` | ☐ |
| C6 | Documentación: Javadoc/TSDoc, OpenAPI, `COMMENT ON`, README del módulo, ADR si cambió una decisión | diff | ☐ |

Un paso se marca ☑ solo con su reporte escrito y su resultado en verde; un comando que falló o no corrió lo deja abierto.

## Convergencia
| Criterio | Prueba | Resultado real | Estado |
|---|---|---|---|
