# Spec: <nombre de la funcionalidad> (`<slug>`)

> Estado: borrador | revisada | aprobada · Dueño: <quién lo pidió> · Fecha: <fecha> · Requisito de origen: <RF-xxx / ticket>

## Problema y objetivo
<El POR QUÉ en 2 a 4 frases.>

## Requerimiento (seis campos, Guía de Análisis the organization)
- **Nombre:** <verbo + objeto>
- **Actor:** <rol que lo ejecuta>
- **Camino principal:** <pasos cuando todo sale bien>
- **Alternos:** <A1, A2… qué pasa cuando algo se desvía>
- **Reglas de negocio:** <R1, R2… con su RN del catálogo si aplica>
- **Criterios de aceptación:** <CA1, CA2… verificables>

## Requisitos funcionales (EARS, observables desde fuera, sin tecnología)
- CUANDO <evento o entrada>, EL SISTEMA DEBERÁ <respuesta observable>.
- MIENTRAS <estado>, EL SISTEMA DEBERÁ <comportamiento>.
- SI <condición no deseada>, ENTONCES EL SISTEMA DEBERÁ <respuesta>.
- DONDE <característica opcional esté presente>, EL SISTEMA DEBERÁ <comportamiento>.

## Requisitos del contrato que no son interacción
Disponibilidad · tiempos de respuesta · volumen · conservación de la información · accesibilidad (WCAG 2.1 AA) · seguridad
(autorización por acción: 401/403/409).

## Observabilidad: cómo se sabe en producción que funciona
Por cada requisito, la señal que lo demuestra en ejecución: métrica, traza, log estructurado o evento de auditoría (en org, la
bitácora del Estándar de auditoría o la auditoría de negocio de `backend-seguridad`), dónde se ve y cuándo alerta. Sin señal, el requisito
solo está probado en el ambiente de pruebas.

| Requisito | Señal | Dónde se ve | Cuándo alerta |
|---|---|---|---|

## Trazabilidad con las pruebas
Cada requisito (`RF-xxx`, `RQ-xx`) lo cita al menos una prueba: en su nombre, en un comentario o en la etiqueta del escenario (`@RQ-09`,
la misma que lee centinela-smart-tests). El verificador `spec_traceability` lo comprueba.

## Fuera de alcance
<Lo que explícitamente no se hace.>

## Decisiones y por confirmar
| Tema | Decisión | Quién decidió |
|---|---|---|
