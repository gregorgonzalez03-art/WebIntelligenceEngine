# Web Intelligence Engine — checkpoint after milestone 4

Date: 2026-12-02. Windows-first local TypeScript project. This file records the reviewed stopping point; it does not authorize implementation of the next milestone by itself.

## Status

- Milestones 1–4 implemented: passive browser capture, sanitized SQLite evidence and search, structural JSON analysis and session diff, static JavaScript intelligence, passive security/privacy findings.
- Milestone 4: SQLite schema v4; 17 deterministic security rules; minimal HTTP policy projection (no cookie values or authorization headers); evidence-linked findings and coverage diagnostics.
- Codex reported Windows Node 24.15.0 typecheck success and 24/24 passing tests (including 3 Chromium integrations); local lab reported 17 security checks. Independent review was static, not a rerun of the tests.
- Independent review of WIE-Phase4.zip (50 files) confirms the main implementation and tests exist. Approved as a development checkpoint, not as a security certification.

## Known limitations and targeted follow-ups

- README.md's milestone 3 paragraph still states a 1 MiB AST limit; the current budget table and code specify 2 MiB default / 4 MiB maximum for both sanitization and AST source size. Correct the stale paragraph during the next planned change.
- AST traversal and output budgets are now independent. Output prioritizes client security, then structural observations, then routine bindings/properties; omitted counts do not measure unvisited nodes. Babel parsing occurs before bounded AST traversal, so traversal limits are not hard process-memory limits.
- JavaScript/JSON and endpoint correlations are heuristic; relative API literals may be resolved using the script origin, not the document origin. Do not interpret them as confirmed server behavior.
- Old captures lack the v4 HTTP policy projection; recapture if those policies are needed. Cookie metadata can be incomplete for redirects or revalidations. HSTS tests use synthetic HTTPS evidence. Privacy redaction is best effort; review data locally before sharing.
- Current findings are passive indicators or observations; lab verification verifies detection, not a third-party vulnerability. Active testing only in explicitly authorized lab environments.

## Next milestone (not started)

Milestone 5: read-only MCP integration with bounded sanitized evidence and prompt-injection defenses, as specified in ROADMAP.md. Reuse existing query and analysis infrastructure. Design the read-only data boundary, explicit session scoping, minimal outputs, bounded queries and adversarial local fixtures before wiring an AI agent. Do not expose raw authentication material or permit captured content to act as instructions. Do not implement milestone 6 yet.

## Resume workflow

Open the existing repository in VS Code. Check `git status --short` and `git log -1 --oneline`. Use a new Codex session from the repository directory; check `/status` and AGENTS.md. Use the next explicitly supplied milestone instruction. No need to reinstall unchanged dependencies or rerun the full suite just to resume.

Quota snapshot after milestone 4: 83% remaining in the 5-hour window (reset shown at 18:04), 91% weekly remaining (reset shown 9 Dec 08:04). Historical values only. GPT-6.2-Sol High was used. Continue narrowly scoped tasks, focused tests, one final regression run as needed, and concise output. Actual elapsed time includes possible approval waits; it is not a measure of model usage.

Keep source backups separate from captures, profiles, databases, secrets, and installed dependencies. Preserve Git history locally; do not publish it without an explicit decision.
