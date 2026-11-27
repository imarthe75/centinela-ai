---
name: sdd-org
description: "Desarrollo dirigido por especificación en proyectos org: spec con el requerimiento en los seis campos de la metodología the organization y requisitos en formato EARS, plan, tareas con requisito de origen y fase de convergencia que verifica cada criterio de aceptación contra el código y la salida real de las pruebas. Úsala en funcionalidades no triviales, cambios de varios archivos o requisitos ambiguos (comando /spec); no para un typo ni un arreglo de una línea."
---

# Desarrollo dirigido por especificación (SDD)

Ordena el trabajo de una funcionalidad en artefactos escritos que se revisan antes de programar. Complementa a `metodologia-ca` (cómo se
escribe el requerimiento), `writing-plans` (cómo se planea), `bdd-spec-driven-development` (cómo se vuelve prueba) y
`delegacion-subagentes` (cómo se reparte). La «constitución» del proyecto ya existe: `AGENTS.md` y `rules/`; no se crea otra.

## Fases (una a la vez; no se avanza sin el artefacto escrito)
1. **Especificar** — `docs/specs/<slug>/spec.md` con `references/spec.md`: problema, requerimiento en los **seis campos** de la Guía de
   Análisis (nombre, actor, camino principal, alternos, reglas de negocio, criterios de aceptación), requisitos funcionales en EARS,
   requisitos del contrato que no son interacción (disponibilidad, tiempos, volumen), la señal que demuestra cada requisito en producción
   (observabilidad), fuera de alcance. Dice el QUÉ y el POR QUÉ, sin tecnología.
2. **Aclarar** — solo lo que bloquea: como máximo 5 preguntas a la persona, juntas en un solo mensaje. Lo demás se decide y se anota en la
   spec con su decisión y quién la tomó.
3. **Planear** — `plan.md` con el CÓMO: arquitectura, contratos de API y datos, migraciones, skills por tarea y ADR necesarios.
4. **Desglosar** — `tasks.md` con `references/tasks.md`: tareas numeradas, cada una con **requisito de origen**, responsable, archivos,
   criterio de aceptación y la prueba que lo demuestra.
5. **Implementar** — por tarea, prueba primero (`test-driven-development`) y encargos completos si se delega.
6. **Converger** — cada criterio de aceptación se verifica **contra el código y la salida real de las pruebas**; el estado se marca en
   `tasks.md`; lo que falle se corrige y se repite. Cada requisito lo cita al menos una prueba (`python verifiers/run.py --only
   spec_traceability`). Lo no verificado se declara como tal.

## Carril rápido
Un cambio que edita **como máximo 5 archivos** y **no toca** migraciones, esquema de base de datos, contratos de API, autenticación ni
autorización lleva una spec corta (`docs/specs/<slug>/spec.md` con el requisito, sus criterios, los archivos y la prueba) y el cierre
obligatorio de `references/tasks.md`; no lleva plan ni desglose. Si no cumple la compuerta, se dice por qué y se sigue el flujo completo.

## Convergencia con revisión adversaria
Cada tarea cierra con el ciclo de `delegacion-subagentes` §5b: `/adversarial` en una sesión distinta (instancia nueva en cada vuelta),
corrección y nueva revisión hasta que no quede ningún P0/P1. Si el mismo bloqueo se repite sin cambios, se detiene y se escala.

## Excusas que no cierran una tarea
| Excusa | Realidad |
|---|---|
| «Es un cambio de una línea, no hace falta spec» | Lleva el carril rápido: spec corta, prueba y cierre |
| «La revisión la hago yo mismo» | La revisión adversaria la hace otra sesión; quien implementó no se revisa |
| «Marco C1 y corro las pruebas después» | Un paso de cierre se marca solo con su reporte y en verde |
| «El criterio no menciona ese error» | Si el código lo valida, se prueba (catálogo de escenarios de `bdd-spec-driven-development`) |
| «La regla es obvia, la asumo» | Solo las reglas Explícitas son requisito; lo demás se pregunta |

## Reglas
- La spec y las tareas son la fuente de verdad. Si el código contradice la spec, se corrige primero la spec (con la persona si cambia el
  alcance) y después el código.
- Solo las reglas **Explícitas** del catálogo `reglas-negocio-core-starter` son requisito; las Inferidas o Propuestas quedan «por
  confirmar» hasta que el dueño funcional las confirme.
- La persona aprueba la spec y el plan antes de implementar.
- Los archivos viven en `docs/specs/<slug>/` y se versionan con el código (evidencia de trazabilidad, `rules/common/compliance.md`);
  nada se publica fuera de la organización (`rules/common/privacidad-y-herramientas.md`).
- La spec no sustituye a los entregables the organization: si el proyecto los exige, el requerimiento se lleva al artefacto con `generador-entregables-ca`.

## Checklist
- [ ] Spec con los seis campos, requisitos EARS, fuera de alcance y criterios de aceptación verificables.
- [ ] Como máximo 5 preguntas; decisiones anotadas.
- [ ] Plan aprobado por la persona antes de programar.
- [ ] Cada tarea con requisito de origen y prueba.
- [ ] Convergencia: cada criterio con la salida real de su prueba; lo no verificado, declarado.
- [ ] Cierre obligatorio C1–C6 con su reporte en `reports/` y revisión adversaria APTO o APTO CON OBSERVACIONES.
