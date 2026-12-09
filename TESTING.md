# Acceptance tests
Use a deterministic loopback laboratory with HTML, JSON, JS, delayed responses, WebSocket messages, a redirect, a deliberately oversized body, synthetic sensitive values and irrelevant assets. Test origin filtering, redaction before persistence, body limits, search accuracy, evidence traceability and graceful shutdown. Verify known expected records and explicitly report unsupported or missed events. Test malformed JSON and interrupted requests. Reports must cite evidence IDs and distinguish facts from hypotheses. Run typecheck and automated tests; do not claim Windows compatibility until verified on Windows. No external targets needed for acceptance.

## Aceptación del hito 7A

`tests/phase07a.test.ts` usa un cliente stdio y una base local con copias del mismo catálogo, una muestra sin revisión y una sesión excluida. Prueba los nombres, tipos, apariciones y testigos publicados, y bloquea ejemplos sintéticos de credenciales, datos personales, rutas dinámicas y solicitudes malformadas. Comprueba el límite exacto de 8.192 puntos de código, el archivo aprobado y la entrada UTF-8 de Codex. El smoke de Electron verifica el contador, el rechazo IPC, la selección por evidencia y la vista previa durante una captura de loopback real.

```powershell
npm.cmd run desktop:build
node --test dist/tests/phase07a.test.js
npm.cmd run desktop:smoke
npm.cmd run typecheck
npm.cmd test
```

Para comparar con 6B desde el árbol de trabajo actual, crea una copia de compilación local del checkpoint. Las rutas bajo `dist` están excluidas de Git.

```powershell
git archive --format=zip --output=dist/wie6b.zip wie-phase6b-final
Expand-Archive -LiteralPath dist/wie6b.zip -DestinationPath dist/wie6b-src
node node_modules/typescript/bin/tsc -p dist/wie6b-src/tsconfig.json --outDir dist/wie6b-build
$env:WIE_PHASE7A_BASELINE = (Resolve-Path dist/wie6b-build/src).Path
node --test dist/tests/phase07a.test.js
Remove-Item Env:WIE_PHASE7A_BASELINE
```

La prueba comparativa demanda el mismo conjunto de 14 etiquetas técnicas, inicia con `wie_brief`, amplía la consulta si faltan el esquema o JavaScript revisados y termina verificando un testigo. Cada ejecución usa 64 unidades y un máximo de 49.152 bytes. Se suman los bytes UTF-8 de los resultados MCP serializados, con ambas representaciones y sin las envolturas JSON-RPC.

| Medición del cliente determinista | 6B (`b0cb81e`) | 7A |
| --- | ---: | ---: |
| Etiquetas técnicas solicitadas que llegaron al cliente | 0 de 14 | 14 de 14 |
| Bytes de resultados serializados | 32.000 | 7.250 |
| Consultas exitosas | 6 | 2 |
| Filas de campo repetidas en los resultados | 10 | 0 |
| Repeticiones de etiquetas solicitadas | 0 | 2 |

En 7A, las dos etiquetas que reaparecieron corresponden a la comprobación final del testigo. En 6B, el cliente recibió filas estructurales con etiquetas ocultas. Estas mediciones describen consultas y bytes del cliente. El laboratorio no llama a un modelo ni mide tokens.

Resultados del 8 de diciembre de 2026 en Windows con Node 24.15.0. La ejecución enfocada del A/B pasó 2 de 2. El typecheck pasó y la regresión final pasó 37 de 37, incluidas las tres integraciones de Chromium. El smoke de Electron 45.6.0 pasó fuera del sandbox de comandos, con cuatro evidencias de la sesión de catálogo y 8.192 caracteres verificados. El primer intento del smoke encontró una restricción ACL de Electron dentro del sandbox de comandos.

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

## Aceptación del hito 6A

`npm.cmd run desktop:build` compila TypeScript y copia los recursos de la ventana. `node --test dist/tests/phase06.test.js` comprueba el proceso Node real, los contratos IPC, aislamiento por sesión, redacción, análisis reanudable, alcance de la revisión, evidencia rastreable y presupuestos separados de consulta y salida en un servidor MCP stdio real.

`npm.cmd run desktop:smoke -- --verify-codex` abre Electron y Chromium en Windows. Captura dos variantes de laboratorio, cierra y analiza ambas, cancela una tercera y verifica que el diario quede sin escrituras pendientes. Revisa la evidencia en el renderer, comprueba que el documento capturado aparezca como texto, genera un informe y autoriza una divulgación. La opción de Codex ejecuta `mcp get wie_desktop` mediante el auxiliar y PowerShell, con un directorio temporal de configuración. La prueba stdio verifica las herramientas y consultas por separado.

Mediciones del smoke en Windows con Electron 45.6.0 y Node.js 24.15.0 el 3 de diciembre de 2026. Los tiempos de análisis excluyen la navegación y captura.

| Prueba | Resultado |
| --- | --- |
| Primera preparación | 22 evidencias, 1 lote, 60 ms |
| Segunda preparación | 22 evidencias, 1 lote, 42 ms |
| Brief de dos sesiones | 3049 bytes JSON, 76 ms |
| Configuración temporal de Codex CLI 0.173.0 | Correcta |
| Pruebas enfocadas de escritorio y MCP | 2 de 2 |
| `npm.cmd run typecheck` | Correcto |
| `npm.cmd test` fuera del sandbox de comandos | 31 de 31, incluidas las 3 integraciones de Chromium |
| Ayuda de la CLI existente | Correcta |

El smoke usa tráfico loopback y la verificación de Codex se limita a la configuración local. La medición del brief usa bytes serializados. La auditoría de npm detectó el aviso GHSA-37g9-w4hg-h9qr en la dependencia preexistente `ws@8.22.1` del servidor del laboratorio.
# Hito 6B · Windows x64

Comandos de verificación de la aplicación y la distribución.

- `npm.cmd run desktop:build`
- `npm.cmd run desktop -- --smoke` mostró `WINDOW_VISIBLE` y terminó con código 0.
- La prueba A/B compiló `window.ts` y `client.ts` de `5676dc7` y usó un perfil temporal. Cambió únicamente `windowsHide` en el proceso Electron. Con ocultamiento, Electron informó `isVisible() = false` y PowerShell devolvió `MainWindowHandle = 0`. Sin ocultamiento, Electron informó `isVisible() = true` y PowerShell devolvió un identificador de ventana distinto de cero. El diagnóstico cerró ambos procesos con código 0.
- `npm.cmd run desktop:package` produjo `dist/WIE-0.1.0-win-x64-portable`.
- `node lab/windows-package-smoke.mjs` copió la distribución fuera del repositorio y comprobó ventana visible, SQLite disponible, salida 0 y lanzamiento del Chromium incluido con sandbox.
- `npm.cmd audit --omit=dev --json` y `npm.cmd audit --json` devolvieron cero avisos. El lockfile fija `ws@8.23.0`.
- `npm.cmd run typecheck` terminó con código 0.
- `npm.cmd test` completó 31 de 31, incluidas las tres integraciones Chromium. Las pruebas cubren el aislamiento de búsqueda, los testigos de descubrimiento, la persistencia de nombres, el token de informe, el agotamiento de MCP y la reserva de verificación. El fixture de MCP valida el cambio de tipo de `config.tier` de número a cadena sin exponer el valor.
- `npm.cmd run desktop:smoke` completó dos capturas de 22 y 21 registros, con análisis de 75 y 36 ms. Verificó el límite del árbol JSON, las 160 líneas del visor, el texto inerte y la cancelación de otra captura. El brief de 2.993 bytes tomó 73 ms. Se omite la ejecución de Codex.

## Medición sintética

`node dist/lab/benchmark-desktop.js` usa dos sesiones de igual tamaño, con JavaScript repetido y variantes JSON. La búsqueda de red es la mediana de 21 consultas. La búsqueda de esquema y las operaciones posteriores se midieron una vez por tamaño. RSS indica la memoria residente del proceso al final de cada tamaño en una misma ejecución. La comparación mide la operación local del escritorio.

| Registros totales | Red mediana ms | Esquema ms | Preparación ms | Lotes | Comparación ms | Brief ms / bytes | SQLite bytes | RSS MiB |
| ---: | ---: | ---: | ---: | ---: | --- | --- | ---: | ---: |
| 1.000 | 6,19 | 9,11 | 949 | 16 | 84,10, primera página de 25 | 23,19 / 2.824 | 2.162.688 | 167 |
| 5.000 | 7,84 | 55,83 | 4.901 | 80 | 4,68, límite de carga | 36,83 / 2.939 | 10.080.256 | 107 |
| 10.000 | 9,42 | 85,04, dos sesiones limitadas | 8.732 | 158 | 4,22, límite de carga | 6,97 / 527 | 19.992.576 | 113 |

La preparación terminó en los tres tamaños. El brief marcó cobertura de seguridad parcial a 1.000 y 5.000 registros, límite de sesión a 10.000 y límite de comparación en los tres tamaños. Los tiempos de rechazo corresponden a la comprobación de carga. El benchmark no mide latencia visual ni admite extrapolaciones a otros conjuntos.

## 6B final · Windows x64

Se ejecutó la regresión con Node.js 24.15.0 y el Chromium fijado. Pasaron 35 de 35 pruebas, incluidas las tres integraciones Chromium, las migraciones y el MCP stdio. La suite enfocada de escritorio y MCP pasó 11 de 11. Tras endurecer la exportación externa frente a retornos de carro aislados y validar el campo de modelo, pasó la prueba dirigida de visores e importación. `npm.cmd run typecheck` pasó con el código final.

| Comprobación | Comando | Resultado |
| --- | --- | --- |
| Regresión | `npm.cmd test` | 35/35, 61,9 s |
| Regresión enfocada | `node --test dist/tests/phase06-final.test.js dist/tests/phase05.test.js dist/tests/phase06.test.js` | 11/11 |
| Redacción, visores e informe tras el endurecimiento final | `node --test --test-name-pattern 'lazy JSON' dist/tests/phase06-final.test.js` | 1/1 |
| Arranque normal de Windows | `npm.cmd run desktop -- --smoke` | Ventana visible, Node 24.15.0, salida 0 |
| Escritorio, Chromium y traspaso manual | `npm.cmd run desktop:smoke -- --verify-codex` | Capturas de 21 y 20 registros, 78 y 55 ms de análisis, cancelación correcta, brief de 2997 bytes en 135 ms. La comprobación de Codex fue solo `mcp get` |
| Portable fuera del repositorio | `node lab/windows-package-smoke.mjs dist/WIE-0.1.0-win-x64-portable-6b-release` | Ventana visible, Node incluido 24.15.0 comprobado por ruta del proceso con PATH acotado, SQLite listo, salida 0 y Chromium con sandbox |
| Instalación Windows x64 | `node lab/windows-package-smoke.mjs --installer dist/WIE-0.1.0-win-x64-setup-6b-release.exe` | Salida 0. Instalación por usuario en carpeta temporal, arranque, reinstalación de la misma versión, desinstalación y conservación byte a byte de SQLite. El Node incluido se verificó por su ruta real. |
| Prueba sintética de aislamiento | `node lab/codex-isolation-smoke.mjs (Get-Command codex.exe).Source` | CLI 0.174.0, código 1. El backend sin elevación rechazó el perfil de lectura restringida |

Los fixtures de volumen verifican transiciones de número a cadena y referencias correctas al inicio, centro y final de la carga. Los tests recorren páginas completas, verifican altas y bajas dentro de la muestra y verifican el ámbito del historial y de la proyección de evidencia. Las pruebas GUI verifican contenido sintético inerte. El guardado de informes externos reutiliza el diálogo nativo de los informes locales.

El portable ocupa 965.802.075 bytes y el instalador ocupa 404.914.738 bytes. SHA-256 del instalador `77e799b403caa8ddc9f5887d5dfd3672622d601b9890dc8eb14d0da50bd70adc`. Los comandos de compilación y las ubicaciones de artefactos están en README.md. La verificación de Codex empleó ayuda, configuración temporal, el comando de consulta de MCP y un perfil con archivos sintéticos. No se ejecutaron modelos.

### Rendimiento medido

`node dist/lab/benchmark-desktop.js`, en Windows x64 con Node.js 24.15.0. Los registros son la suma de dos sesiones sintéticas. La búsqueda de red usa la mediana de 21 consultas y la unificada la mediana de 11. La prueba unificada exige coincidencias en red, JSON y AST. La comparación mide el cálculo inicial y el recorrido de todas las páginas. Cada tamaño devolvió 276 diferencias en el recorrido, incluidas transiciones de número a cadena con los IDs plantados al inicio, centro y final. La preparación terminó en los tres tamaños. El informe y el brief son resúmenes acotados y el brief marcó cobertura parcial de seguridad en los tres casos. RSS indica memoria residente al final del tamaño y SQLite excluye archivos temporales. Los fixtures difieren de la medición histórica y las cifras no son una comparación directa.

| Registros | Red ms | Unificada ms | Preparación ms / lotes | Comparación inicial + paginación ms | Páginas | Informe ms / bytes | Brief ms / bytes | SQLite bytes | RSS MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1.000 | 5,93 | 39,47 | 968 / 16 | 66,94 + 64,91 | 12 | 70,69 / 21.903 | 61,35 / 2.818 | 2.387.968 | 176 |
| 5.000 | 6,94 | 285,17 | 4.963 / 80 | 351,94 + 391,62 | 12 | 508,90 / 21.931 | 357,62 / 2.826 | 11.288.576 | 189 |
| 10.000 | 8,11 | 821,56 | 10.754 / 158 | 915,73 + 885,01 | 12 | 1.242,46 / 22.001 | 938,67 / 2.828 | 22.511.616 | 197 |

Un cliente stdio determinista realizó dos llamadas por tamaño (`wie_brief` y la primera página de `wie_compare`). Se midió el tamaño de las respuestas MCP serializadas. El preajuste de verificación usó 128 unidades y 98.304 bytes. Quedaron 100 unidades totales, incluidas 8 reservadas para verificación, en los tres tamaños.

| Registros | Tiempo de dos llamadas, ms | Bytes devueltos | Bytes restantes |
| ---: | ---: | ---: | ---: |
| 1.000 | 134,20 | 14.602 | 83.702 |
| 5.000 | 764,07 | 14.618 | 83.686 |
| 10.000 | 2.352,76 | 14.622 | 83.682 |
