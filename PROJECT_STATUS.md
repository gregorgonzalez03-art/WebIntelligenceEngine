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
