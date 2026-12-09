# Web Intelligence Engine · hito 7A

Base verificada el 8 de diciembre de 2026. `HEAD` y `wie-phase6b-final` coincidían en `b0cb81e` con el árbol limpio. Este hito inicia la transición a WIE 0.2.0.

- El objetivo conserva hasta 8.192 puntos de código Unicode entre el editor, IPC y la entrada estándar de Codex. El editor muestra el recuento y la revisión presenta el objetivo completo. El archivo de traspaso solo se genera al aprobar.
- El panel de evidencia separa metadatos técnicos de escalares. Presenta rutas JSON con tipos y apariciones, etiquetas de API y referencias AST que califican en su contexto. Muestra el motivo de restricción o indisponibilidad y permite seleccionar por evidencia. MCP vuelve a validar los selectores exactos.
- El cliente determinista recibió 14 etiquetas de catálogo con 2 consultas y 7.250 bytes, frente a 0 etiquetas, 6 consultas y 32.000 bytes en 6B. Las filas de campo repetidas bajaron de 10 a 0. El preajuste equilibrado mantiene 49.152 bytes y reserva 4.096 para evidencia o cobertura junto a 8 unidades. El procedimiento comparativo figura en TESTING.md.
- En Windows con Node 24.15.0, el typecheck y la regresión completa pasaron 37 de 37 pruebas, incluidas las tres integraciones de Chromium. El smoke de Electron 45.6.0 capturó cuatro evidencias de loopback en la sesión de catálogo y verificó el recorrido de 8.192 caracteres hasta la construcción de stdin. Se usó un perfil temporal. El intento dentro del sandbox de comandos encontró una restricción ACL de Electron y el smoke pasó fuera de ese sandbox con el sandbox del renderer activo.
- SQLite v4, los IDs existentes y los archivos de aprobación de escalares siguen siendo compatibles. No hay migración. La revisión estructural conserva un vocabulario deliberadamente conservador y exige contexto reconocible. Los identificadores minificados, los segmentos dinámicos y los análisis incompletos pueden quedar fuera. La correlación AST no prueba comportamiento del servidor.
- El traspaso manual depende de los archivos locales de aprobación y del objetivo. La ejecución directa continúa bloqueada por el aislamiento del anfitrión. No se ejecutó un modelo, no se consultó DemoBlaze y no se generaron instaladores.

---

# Web Intelligence Engine · hito 6B final

Fecha de verificación 2026-12-05. Base `wie-phase6b-local` en `1a6deba`.

- WIE compara y pagina capturas grandes con tipos concretos, diferencias estructurales, cambios sanitizados y testigos. Descubrimientos agrupa los cambios visibles y cruces entre motores. La búsqueda unificada, el orden SQL, los visores paginados y los informes se ejecutan localmente sobre SQLite v4.
- Investigación IA conserva los tres preajustes, la revisión explícita y el traspaso manual. WIE importa el resultado sin ejecutarlo y permite guardarlo como Markdown. Las bases de investigaciones anteriores conservan sus evidencias e IDs.
- La ejecución directa sigue deshabilitada. El perfil sintético fue rechazado por el backend sin elevación de Codex 0.174.0 con `Restricted read-only access requires the elevated Windows sandbox backend`. Falta verificar un perfil de producción y el conjunto efectivo de capacidades del anfitrión. El hito con ejecución integrada queda incompleto.
- Distribuciones verificadas: `dist/WIE-0.1.0-win-x64-portable-6b-release` y `dist/WIE-0.1.0-win-x64-setup-6b-release.exe`. El portable abrió fuera del repositorio sin Node en PATH. El instalador superó la instalación, reinstalación de la misma versión y desinstalación en una ruta temporal, con SQLite conservado. Ambos artefactos carecen de firma de WIE.
- La regresión de Windows pasó 35 de 35. El benchmark recorrió 276 cambios en 12 páginas para cada tamaño de 1.000, 5.000 y 10.000 evidencias. Los tiempos medidos, artefactos y pasos de verificación figuran en TESTING.md. Los comandos de distribución están en README.md. Se utilizaron exclusivamente fixtures locales, sin llamadas a modelos ni telemetría de tokens.

---

# Web Intelligence Engine · estado del hito 6A

Fecha de actualización: 2026-12-03. Proyecto TypeScript local para Windows. El hito 6A parte del tag verificado `wie-phase5` en `7a00c90`.

## Hito 6A

- WIE Desktop funciona con Electron 45.6.0 y el motor Node.js 24.15.0 en otro proceso. Usa la captura Playwright y la base SQLite v4 de WIE. El escritorio ofrece sesiones, captura manual, análisis incremental, exploración de evidencias, comparación, informes y preparación para IA.
- El MCP mantiene las nueve herramientas anteriores y añade `wie_brief`. La revisión local liga las divulgaciones a la evidencia y a las sesiones autorizadas. La invocación copiable usa configuración temporal de Codex CLI.
- El smoke de Windows completó dos capturas de 22 evidencias y canceló una tercera. Los análisis de preparación tomaron 60 ms y 42 ms, un lote cada uno. El brief de dos sesiones ocupó 3049 bytes JSON y se generó en 76 ms. Se verificó la configuración temporal con Codex CLI 0.173.0 sin ejecutar una investigación externa.
- Typecheck correcto y regresión final de 31 de 31, incluidas las tres integraciones de Chromium. El registro detallado y el aviso de npm sobre `ws` del laboratorio están en TESTING.md.
- Límites vigentes. Las métricas corresponden a un smoke de laboratorio. Una captura grande puede necesitar reanudar la preparación o reducir el alcance de una consulta. El detector pasivo conserva incertidumbre por muestreo, redacción y cobertura. La ejecución externa requiere que PowerShell encuentre `codex.exe`. La invocación manual deja los permisos del anfitrión bajo su configuración de Codex.

## Status

- Milestones 1–5 implemented: passive browser capture, sanitized SQLite evidence and search, structural JSON analysis and session diff, static JavaScript intelligence, passive security/privacy findings, and bounded read-only MCP investigation.
- Milestone 4: SQLite schema v4; 17 deterministic security rules; minimal HTTP policy projection (no cookie values or authorization headers); evidence-linked findings and coverage diagnostics.
- Codex reported Windows Node 24.15.0 typecheck success and 24/24 passing tests (including 3 Chromium integrations); local lab reported 17 security checks. Independent review was static, not a rerun of the tests.
- Independent review of WIE-Phase4.zip (50 files) confirms the main implementation and tests exist. Approved as a development checkpoint, not as a security certification.
- Milestone 5 starts from `wie-phase4` (`95b3dfb`). It adds nine stdio tools using the pinned official TypeScript SDK `@modelcontextprotocol/sdk@1.32.2`, SQLite v4 immutable reads, explicit startup session scope, evidence-linked results and local scalar review. Codex CLI `0.173.0` command syntax was checked locally. The README includes the explicit registration, discovery, investigation and removal commands.
- Verified on Windows with Node 24.15.0. Typecheck passed. The focused MCP suite passed 5/5. The complete suite passed 29/29 outside the command sandbox, including three existing Chromium integrations and the MCP read of persisted laboratory results. Chromium timed out inside the sandbox. Tool discovery was exercised with the official MCP client and stdio. Global Codex registration and model execution were left to the documented commands.

## Known limitations and targeted follow-ups

- README.md now records the 2 MiB default and 4 MiB maximum for sanitization and AST source size.
- AST traversal and output budgets are now independent. Output prioritizes client security, then structural observations, then routine bindings/properties; omitted counts do not measure unvisited nodes. Babel parsing occurs before bounded AST traversal, so traversal limits are not hard process-memory limits.
- JavaScript/JSON and endpoint correlations are heuristic; relative API literals may be resolved using the script origin, not the document origin. Do not interpret them as confirmed server behavior.
- Old captures lack the v4 HTTP policy projection; recapture if those policies are needed. Cookie metadata can be incomplete for redirects or revalidations. HSTS tests use synthetic HTTPS evidence. Privacy redaction is best effort; review data locally before sharing.
- Current findings are passive indicators or observations; lab verification verifies detection, not a third-party vulnerability. Active testing only in explicitly authorized lab environments.
- MCP requires a closed and checkpointed local capture database. Pending analyses require an explicit local CLI run and a fresh MCP connection. Search uses structural and metadata indexes. Opaque references live for the current connection. Projection and query limits can require narrower follow-ups. The host agent's other permissions remain governed by its own configuration.

## Trabajo pendiente para 6B

Empaquetado de Windows y evaluación de rendimiento con capturas más grandes. Si se integra la ejecución de Codex en la ventana, quedan por diseñar la detección de la instalación, el manejo de permisos y el ciclo de vida del proceso y sus resultados. El traspaso actual es manual y su configuración temporal ya se comprobó localmente.

## Resume workflow

Open the existing repository in VS Code. Check `git status --short` and `git log -1 --oneline`. Use a new Codex session from the repository directory; check `/status` and AGENTS.md. Use the next explicitly supplied milestone instruction. No need to reinstall unchanged dependencies or rerun the full suite just to resume.

Quota snapshot after milestone 4: 83% remaining in the 5-hour window (reset shown at 18:04), 91% weekly remaining (reset shown 9 Dec 08:04). Historical values only. GPT-6.2-Sol High was used. Continue narrowly scoped tasks, focused tests, one final regression run as needed, and concise output. Actual elapsed time includes possible approval waits; it is not a measure of model usage.

Keep source backups separate from captures, profiles, databases, secrets, and installed dependencies. Preserve Git history locally; do not publish it without an explicit decision.
# Hito 6B · validación parcial

Fecha de actualización 2026-12-04. Base verificada `wie-phase6a` en `5676dc7`. WIE incorpora Descubrimientos, búsqueda global, visores acotados, nombres locales, informes Markdown y presupuestos MCP con reserva de verificación. La salida de comparación y el brief incluyen los tipos estructurales de ambos lados.

La entrada normal mostró la ventana y devolvió código 0 en Windows. La regresión pasó 31 de 31 y el smoke de laboratorio comprobó los visores. Se verificó una copia del paquete fuera del repositorio con Node 24.15.0, SQLite y el Chromium incluido. La distribución disponible es `dist/WIE-0.1.0-win-x64-portable`, sin firma propia ni instalador.

La prueba A/B con la ventana y el cliente IPC del checkpoint reprodujo el arranque invisible al usar `windowsHide: true`. Al cambiar únicamente esa opción, Electron informó de una ventana visible y Windows devolvió un identificador de ventana principal. El arranque corregido elimina el ocultamiento y muestra explícitamente la ventana tras el saludo del backend y la carga local. Para Codex sigue vigente el traspaso manual aprobado. El modo de solo lectura de la CLI no acredita el aislamiento de los archivos y herramientas de WIE.
