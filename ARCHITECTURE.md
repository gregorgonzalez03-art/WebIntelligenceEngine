# Architecture
Node 24, TypeScript strict, npm workspaces only when useful. Modules live in src/{cli,capture,storage,redaction,analysis,reporting}, tests and lab. Playwright runs Chromium with an isolated profile and listeners registered before navigation. CDP adds coverage, with unsupported events documented. Evidence includes session ID, evidence ID, timestamp, origin, type, status, MIME, size, truncation and sanitized content. SQLite provides FTS5 on Windows. Capture adapters, persistence and analysis have separate interfaces. The CLI supports capture, search, schema analysis, static JavaScript analysis, report and diff.

## Hito 2

- Playwright inicia Chromium con su sandbox habilitada. CDP observa la página inicial y adjunta targets adicionales por el canal de Playwright. Chromium conserva sus políticas de caché y service workers. Un complemento de metadatos cubre eventos tempranos del contexto y reconcilia duplicados por método, URL, origen del evento y proximidad temporal.
- La política distingue límites de cuerpo, reservas de lecturas, almacenamiento del protocolo, número de registros y bytes lógicos por sesión. Los códigos de omisión acompañan registros conservados y se acumulan también cuando se descartan registros. Se guarda un checkpoint de contadores cada dos segundos y se confirma cada registro de forma independiente.
- La migración SQLite v2 aplica cambios de esquema y recalcula redacción, endpoints, rutas e índices en una transacción. Evidencia, rutas y cargo de almacenamiento se insertan de forma atómica. La búsqueda usa FTS5, filtros estructurales y un cursor sobre la secuencia.
- La extracción JSON recorre objetos y arrays sanitizados. Agrupa variantes de elementos, contabiliza documentos y apariciones y distingue huellas de estructura y de contenido. La comparación empareja muestras observadas por endpoint, estado HTTP y consulta, y aporta testigos por diferencia. El informe Markdown separa observaciones, hipótesis sustentadas en repeticiones y comprobaciones ejecutadas por el laboratorio.

## Hito 3

- Babel analiza JavaScript sanitizado con un visitante acotado. SQLite v3 vincula cada evidencia y fuente embebida a un análisis reutilizable por huella del texto sanitizado. Cada evidencia se confirma en una transacción y la siguiente ejecución retoma los pendientes.
- Los cruces consultan rutas JSON y endpoints de la sesión junto con los resultados AST. Los vínculos muestran el criterio de coincidencia, la confianza y el ID del testigo. Los mapas capturados guardan una proyección de fuentes sanitizadas. Sus posiciones se refieren a esa proyección.

## Hito 4

- CDP proyecta una lista cerrada de políticas HTTP antes de entregar la evidencia al almacenamiento. SQLite v4 añade `response_policies`. La política individual conserva estados de ausencia, indisponibilidad o interpretación inválida. El complemento de Playwright marca indisponibles las cabeceras que su vista filtrada no muestra.
- El evaluador pasivo recibe la proyección, diagnósticos de redacción, tipos de rutas JSON y señales AST acotadas. Cada transacción registra el procesamiento de una evidencia, sus motivos de cobertura y los vínculos de los hallazgos. El análisis retoma un cursor por sesión y agrupa por regla y contexto sanitizado. El informe y la consulta leen los resultados guardados.
- La caché de análisis JavaScript incorpora la revisión del analizador y sus presupuestos. La travesía conserva un límite propio y el cupo de salida prioriza señales y estructura. Cada entrada guarda los descartes contados. Los vínculos de v3 permanecen consultables hasta su actualización incremental.
