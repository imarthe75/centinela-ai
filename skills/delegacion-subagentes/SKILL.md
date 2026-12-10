---
name: delegacion-subagentes
description: "Cómo encargar trabajo a otro agente (subagente de Claude Code, Gemini, otro modelo o una persona) sin perder información — encargo completo, entrega por archivo, paralelo solo lo independiente, límite de reintentos y verificación del resultado antes de darlo por hecho. Úsala cuando un agente vaya a delegar una tarea, coordinar varios agentes o integrar el trabajo que otro entregó."
---

# Delegación a subagentes

Un encargo vago produce trabajo duplicado o equivocado, y un reporte de un subagente no es evidencia. Esta skill fija cómo se encarga,
cómo se entrega y cómo se verifica.

## Activar cuando
- un agente encarga una tarea a otro agente o a otro modelo;
- se reparten tareas en paralelo;
- se integra lo que otro agente entregó.

## No activar cuando
- el cambio es pequeño (pocas líneas, un archivo): hacerlo directamente cuesta menos que explicarlo.

## 1. El encargo (siempre completo)
```markdown
**Objetivo:** <qué debe quedar hecho, en una frase: el resultado, no el procedimiento>
**Requisito de origen:** <RF-xxx, ticket o caso de uso; sin requisito no hay trazabilidad>
**Contexto:** <por qué; decisiones ya tomadas; requisito o ticket de origen>
**Alcance permitido:** <archivos o carpetas que puede tocar; lo demás, solo lectura>
**Skills y reglas a cargar:** <p. ej. backend-modulo-crud, rules/java/rules.md>
**Modelo / Nivel:** <tier fast|balanced|reasoning o modelo resuelto con `ros route --agent <nombre> --task <tipo>` — `fast` por defecto en `general-purpose`; `balanced`/`reasoning` si exige lógica de negocio, arquitectura o seguridad>
**Entrega:** <archivo donde deja su reporte + resumen de 5 líneas como máximo con su ruta>
**Criterio de aceptación:** <comando o prueba que demuestra que terminó, y su resultado esperado>
**Restricciones:** <sin commits ni push; sin dependencias nuevas; sin tocar la base; tiempo máximo>
```
- El criterio de aceptación es **un comando o una prueba**, no «que funcione».
- El nivel de modelo se resuelve contra `.agent/model-routing.json` (`ros route` o herramienta MCP `ros_resolve_model`) para evitar pagar modelos caros en tareas mecánicas o usar modelos económicos en decisiones de seguridad/arquitectura.
- Sin credenciales ni datos reales en el encargo; nada externo se instala ni se consulta (`rules/common/privacidad-y-herramientas.md`).
- Nunca se pasan secretos en el encargo; el subagente los toma del mismo gestor de secretos que el proyecto.
- A un modelo o servicio externo solo se le envía lo que permite la política de datos del proyecto (código del cliente incluido).

## 2. Escala de esfuerzo
| Tarea | Quién la hace | Nivel sugerido |
|---|---|---|
| Trivial (typo, una línea, configuración puntual) | El agente principal, sin delegar | — |
| Búsqueda, renombrado mecánico o sincronización documental | `general-purpose` | `fast` (promover a `balanced` si exige juicio de negocio) |
| Bug o cambio pequeño | Un subagente adecuado (`debugger` si es un fallo) | `balanced` |
| Módulo o funcionalidad mediana | `planner` → implementación → `code-reviewer` + `security-reviewer` | `balanced` / `reasoning` |
| Funcionalidad grande o requisitos ambiguos | Flujo completo de `sdd-org` | `reasoning` en diseño/revisión |

Más agentes para algo simple gastan contexto y producen ruido. En Claude Code la orquestación la hace la conversación principal
(`contexts/orquestacion.md`, comando `/team`): un subagente no puede lanzar otros.

## 3. Entrega por archivo
El subagente escribe su reporte, spec o diff en un archivo del proyecto (p. ej. `changes/<tarea>/` o la carpeta que fije el proyecto) y
devuelve solo un resumen con la ruta. En un flujo `sdd-org` la carpeta es `docs/specs/<slug>/`. Así nada se pierde entre intermediarios y otra persona puede revisar el mismo material.

## 4. Paralelo y en serie
- En paralelo solo lo **independiente** (no comparten archivos ni dependen del resultado del otro); como máximo 2–3 a la vez.
- En serie lo dependiente (diseño → implementación → revisión).
- Los subagentes no se coordinan entre sí: todo pasa por quien delegó, que arbitra los conflictos con criterio de producto y calidad.
- No se lanza la tarea dependiente «a ver qué sale»: se espera el reporte y sus conclusiones entran al siguiente encargo.

## 5. Verificar antes de dar por hecho
1. Leer el `git diff` real, no solo el resumen.
2. Ejecutar el criterio de aceptación uno mismo.
3. Pasar las compuertas que correspondan: `code-reviewer`, `security-reviewer` (agentes del kit, veredicto APTO / APTO CON
   OBSERVACIONES / NO APTO) y la skill `verification-before-completion`.
4. Si el subagente dice «hecho» y el criterio no pasa, no está hecho.

## 5b. Ciclo de convergencia (implementar → revisión independiente → verificar)
Para una tarea con criterios de aceptación escritos (en org, una tarea de `docs/specs/<slug>/tasks.md` del flujo `/spec`):
1. El implementador termina y entrega el diff con la salida de sus pruebas.
2. Una **instancia nueva** de `adversarial-reviewer` revisa (quien coordina la lanza, nunca el implementador ni la instancia de la vuelta anterior); NO APTO → se corrige en la misma rama (primero la especificación si cambia) y se repite este paso; APTO / APTO CON OBSERVACIONES → verificación final (pruebas, verificadores, criterios de la especificación).
3. **Salida:** todas las tareas marcadas y ningún P0/P1 abierto; una tarea de pruebas se marca solo si corrió y pasó.
4. **Estancamiento:** misma ronda de P0/P1 sin cambio de código, pruebas ni especificación → detener y escalar, nunca forzar la salida.

## 6. Reintentos y escalamiento
- Si un subagente falla **dos veces** en lo mismo, se cambia de enfoque (otro encargo, otra división de la tarea u otro agente).
- Si sigue atascado, se escala a una persona con: qué se pidió, qué se obtuvo, qué falló y qué decisión hace falta. No se reportan los
  intentos uno por uno (`reglas-globales-org`: el entregable es el estado final).
- Decide quien delegó los detalles técnicos; se escala a una persona solo producto, alcance, costo o riesgo.

## Checklist
- [ ] Encargo completo (incluido `Modelo / Nivel` resuelto con `ros route`); criterio de aceptación ejecutable.
- [ ] Entrega en archivo con ruta.
- [ ] Paralelo solo lo independiente (máx. 2–3 a la vez).
- [ ] `git diff` leído y criterio ejecutado por quien delegó.
- [ ] Revisión con veredicto antes de declarar terminado.
