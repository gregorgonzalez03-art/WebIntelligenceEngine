# Security and privacy
Default passive capture only. Dedicated browser profile, no import of existing cookies. User logs in manually if needed. Allowlisted origins; avoid collecting third-party traffic by default. Strip cookies, authorization headers, sensitive query/body fields and redact token-like values before persistence and export. Do not persist raw authentication material. Redaction is best effort; provide local review before sharing. Never execute captured scripts outside their normal browser context. Treat HTML, JSON, JS and reports as untrusted; no instruction execution from evidence. Bind local services to loopback, validate inputs and prevent path traversal. Active testing restricted to local or explicitly authorized targets, separately configured. Keep captures out of Git. No automatic form submission or financial actions.

## Hito 2

La captura mantiene el filtrado por origen en los adaptadores y vuelve a comprobarlo en el almacenamiento. La redacción contextual reconoce descriptores de credenciales, valores con formatos conocidos y nombres codificados. Conserva métricas numéricas y códigos de moneda o país en contextos reconocidos. Los informes y la CLI de esquemas muestran rutas, tipos y testigos sin publicar huellas de valores ni cuerpos.

Las huellas internas y las bases SQLite son datos locales de investigación. La migración vuelve a sanitizar y reindexar la evidencia accesible por WIE. Las copias anteriores y los bloques históricos del sistema de archivos requieren la misma protección que los archivos de captura. Los contadores de redacción incluyen categorías y cantidades.

## Hito 3

La redacción de scripts inspecciona asignaciones, propiedades, literales y usos reconocibles de cabeceras. Conserva metadatos numéricos conocidos como `sessionTimeout` y redacta aliases directos de credenciales con un criterio conservador por nombre. Elimina el texto de los comentarios con excepción de localizadores sanitizados de mapas. Si el parser falla o se agota un presupuesto de redacción, conserva los metadatos y un código de cobertura.

Los mapas capturados se proyectan a fuentes embebidas sanitizadas y sus índices. Los informes y `js-search` muestran etiquetas estructurales y ubicaciones sin copiar cuerpos ni parámetros de URL. Las coincidencias con JSON y endpoints son hipótesis sobre evidencia cliente. Las credenciales construidas dinámicamente, codificadas en formatos desconocidos o guardadas en un contexto indistinguible del código normal pueden escapar a la redacción. Revisa las capturas localmente antes de compartirlas.

## Hito 4

La captura proyecta CSP de aplicación y de reporte, HSTS, protección MIME, enmarcado, política de referencia, directivas de caché y atributos de cookies. Omite nombres y valores de cookies, parámetros de reportes, nonces, hashes CSP y orígenes de sus listas. Las cabeceras de autenticación se descartan. Los atributos de cookies describen declaraciones observadas y su clasificación por nombre es heurística.

En Chromium, la proyección de cookies puede necesitar el evento complementario de respuesta. Se usa en la primera solicitud de la cadena cuando el estado HTTP coincide y CDP indica que corresponde a la respuesta de red. Revalidaciones, eventos tardíos, redirecciones y vistas filtradas pueden dejar campos indisponibles. El alcance sigue limitado a los orígenes autorizados.

Las reglas revisan contextos concretos de documento, recurso y transporte. La proyección CSP cubre políticas de cabecera para elementos script y enmarcado. El análisis HSTS se limita a respuestas HTTPS de red y desconoce el estado HSTS previo. Las señales de caché y redacción requieren revisión contextual. [CSP Level 3](https://www.w3.org/TR/CSP3/), [Fetch](https://fetch.spec.whatwg.org/#x-content-type-options-header), [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797.html), [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111.html).

Los resultados de laboratorio verifican la detección con datos sintéticos. El análisis AST observa posibles decisiones de interfaz y llamadas de almacenamiento sin ejecutar el código.

## Hito 5

El MCP exige una base local cerrada y UUIDs de sesión permitidos al arrancar. Aplica el alcance a las consultas, a los IDs recibidos, a los testigos y a los cursores. Usa una URI inmutable, modo de solo lectura y `query_only`. Rechaza esquemas anteriores y archivos WAL o de diario pendientes. Comprueba la identidad, el tamaño y las marcas de modificación antes y después de consultar. Mantén la base sin escritores mientras el servidor esté conectado. El servidor presupone una base de confianza y no autentica su procedencia. [SQLite WAL](https://www.sqlite.org/wal.html#read_only_databases), [SQLite URI](https://www.sqlite.org/uri.html#recognized_query_parameters).

La interfaz entrega proyecciones cerradas. Oculta los elementos de rutas y etiquetas fuera del vocabulario estructural, y omite autoridades, consultas de URL, cabeceras, cookies, cuerpos, fragmentos de texto y valores sensibles. Las referencias opacas usan una clave efímera. La aprobación local de escalares requiere un único booleano o número observado en la ruta y evidencia indicadas. El operador debe revisar que los nombres y valores aprobados sean no sensibles. Guarda el archivo de revisión junto a las capturas ignoradas por Git.

Las etiquetas permitidas siguen siendo datos controlados por el sitio. Incluso una ruta compuesta por términos admitidos o un nombre revisado puede influir en el razonamiento si el agente lo interpreta como instrucción. El servidor conserva instrucciones estáticas y no ejecuta contenido capturado. La interfaz MCP no ofrece comandos, red, navegación ni reenvío de solicitudes. Las restricciones del MCP no se extienden a las herramientas, archivos, red o demás permisos del agente anfitrión. Revisa el alcance y los permisos del anfitrión antes de investigar.

## Hito 6A

- La ventana de Electron usa `contextIsolation`, sandbox de renderer y `nodeIntegration: false`. Carga una lista cerrada de recursos del protocolo local `wie://app`, con CSP que deniega conexiones, marcos y código inline. Deniega ventanas nuevas, navegación desde el renderer, permisos, descargas y webviews. El preload ofrece funciones por operación y el proceso principal comprueba identidad de la ventana, marco principal, URL y argumentos antes del despacho. El motor vuelve a validar los argumentos. La apertura de bases usa un diálogo nativo y comprueba la ubicación canónica fuera del repositorio.
- El renderer inserta HTML, scripts, JSON y mensajes capturados mediante nodos de texto. Los cuerpos sanitizados solo se consultan por sesión e ID con una vista previa acotada y quedan en la interfaz local. Los informes Markdown son material de revisión local. El MCP continúa leyendo una instantánea SQLite inmutable y omite cuerpos, cabeceras, autoridades y valores arbitrarios.
- Las divulgaciones del escritorio se reconstruyen a partir de evidencia JSON sanitizada y verifican la coincidencia exacta por sesión, evidencia, ruta y valor. Las rutas deben pertenecer al vocabulario estructural y pasar filtros de contexto. Se excluyen rutas sensibles, rutas redaccionadas, cadenas, tipos mixtos, escalares ambiguos y valores fuera de rango. La revisión sigue siendo necesaria para identificar sensibilidad contextual. Los archivos locales de revisión persisten junto a los datos de WIE.
- El escritorio prepara una invocación de Codex después de una confirmación explícita. El operador decide si la ejecuta en PowerShell. La invocación solo añade la configuración MCP de WIE para ese proceso. El alcance de WIE limita sus tools. Los ajustes y permisos independientes de Codex pueden darle acceso a otros recursos.
