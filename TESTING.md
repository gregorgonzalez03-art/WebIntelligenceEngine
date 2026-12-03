# Acceptance tests
Use a deterministic loopback laboratory with HTML, JSON, JS, delayed responses, WebSocket messages, a redirect, a deliberately oversized body, synthetic sensitive values and irrelevant assets. Test origin filtering, redaction before persistence, body limits, search accuracy, evidence traceability and graceful shutdown. Verify known expected records and explicitly report unsupported or missed events. Test malformed JSON and interrupted requests. Reports must cite evidence IDs and distinguish facts from hypotheses. Run typecheck and automated tests; do not claim Windows compatibility until verified on Windows. No external targets needed for acceptance.

## Aceptación del hito 2

Ejecuta `npm.cmd run typecheck` y `npm.cmd test` en Windows con el Chromium fijado. La suite debe comprobar una base creada con el esquema v1, la conservación de IDs, la recuperación de una sesión cuyo propietario terminó, los presupuestos y la estabilidad de páginas mientras se insertan nuevos registros.

El laboratorio compara dos contextos nuevos y ofrece JavaScript y JSON de más de 1 MiB, variantes de esquema, repeticiones, respuestas cacheables, popup, worker dedicado, service worker y marco de otro sitio local. Comprueba los testigos de campo y tipo, las diferencias de valores sanitizados, la distinción de cobertura incompleta y la ausencia de los secretos sintéticos en los resultados estructurales. `lab-verify` conserva las comprobaciones de cuerpos grandes y del cambio de configuración como resultados de laboratorio vinculados a evidencia.

## Aceptación del hito 3

Las pruebas locales amplían los casos existentes con análisis incremental, reutilización de JavaScript minificado, ubicación e IDs trazables, coincidencias JSON por ruta y por nombre, cruces con endpoints, mapas externos ya capturados y códigos para sintaxis malformada, contenido omitido y presupuestos agotados. Verifican la migración v2, la conservación de `sessionTimeout`, la ausencia de una credencial sintética en SQLite y el informe, y que los recorridos AST y JSON dejen de leer entradas al alcanzar el límite. El laboratorio con Chromium comprueba también un vínculo entre el literal de un script capturado y una respuesta observada.

## Aceptación del hito 4

`tests/phase04.test.ts` cubre estados de metadatos, aplicación contextual, atributos de cookies, correlación del evento complementario, deduplicación, paginación, evidencia vinculada, migración v3 y presupuestos JavaScript. HSTS y el transporte sin TLS se comprueban con evidencia sintética sin tráfico fuera de loopback.

`lab-verify` navega a páginas con políticas deliberadamente distintas y carga scripts y datos JSON del mismo origen. Comprueba las diferencias entre CSP de reporte y aplicación, enmarcado, protección MIME, política de referencia, atributos de cookies, caché y señales de exposición sintética. La prueba de Chromium busca los valores sintéticos en los resultados, en Markdown y en los archivos SQLite y WAL.

Resultados del 2 de diciembre de 2026 en Windows con Node 24.15.0 y el Chromium instalado por Playwright.

| Verificación | Resultado |
| --- | --- |
| `node --test dist/tests/phase04.test.js dist/tests/phase02.test.js` | 16 de 16 |
| `node --test --test-name-pattern "advanced targets" dist/tests/lab.test.js` | 1 de 1, con 17 comprobaciones de seguridad vinculadas a evidencias |
| `npm.cmd run typecheck` | Correcto |
| `npm.cmd test` | 24 de 24, incluidas las 3 pruebas de Chromium |

## Aceptación del hito 5

`tests/phase05.test.ts` inicia un proceso real con el transporte stdio del SDK y lo consulta desde un cliente MCP. Comprueba descubrimiento de nueve herramientas, aislamiento de sesiones y testigos, paginación por bytes, presupuestos acumulados, cobertura pendiente o incompleta, aprobaciones de escalares, argumentos inválidos y cierre del proceso. Las muestras incluyen texto de inyección, etiquetas con identificadores y valores sensibles sintéticos. Las pruebas revisan respuestas, errores y stderr, comparan los bytes y archivos de la base antes y después de la conexión, y comprueban el rechazo de esquemas viejos, WAL pendiente y cambios en la base. El laboratorio de Chromium también consulta por MCP los resultados de detección ya persistidos.

Ejecuta la prueba enfocada con `npm.cmd run build` y `node --test dist/tests/phase05.test.js`. `npm.cmd test` incluye las tres integraciones con Chromium y las pruebas MCP.

Resultados en Windows con Node 24.15.0 y el Chromium ya instalado por Playwright.

| Verificación | Resultado |
| --- | --- |
| `npm.cmd run typecheck` | Correcto |
| `node --test dist/tests/phase05.test.js` | 5 de 5 |
| `npm.cmd test` fuera del sandbox de comandos | 29 de 29, incluidas las 3 pruebas de Chromium |

El primer intento de regresión agotó el tiempo de las tres pruebas de Chromium dentro del sandbox. La repetición con el navegador instalado, fuera de ese sandbox, completó la suite.
