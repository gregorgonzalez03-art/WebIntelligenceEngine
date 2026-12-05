import { randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { cleanScriptLiteral } from '../redaction/sanitize.js';
import { WieError } from '../model.js';
import { maxImportBytes } from './report-limits.js';

export interface ReportMetadata {
  sessionIds: string[];
  objective: string;
  preset: string;
  status: 'completed' | 'cancelled';
  model: string | null;
  authorizedAt: string;
  durationSeconds: number | null;
  usage: null;
  limits: { queryUnits: number; resultBytes: number; briefBytes: number };
  coverage: { missing: string[]; limitedSections: string[] };
}

interface ReportHeader extends ReportMetadata {
  id: string;
  importedAt: string;
  origin: 'external_manual';
}

export class ExternalReports {
  constructor(private readonly file: string) {}

  #read<T>(operation: (db: DatabaseSync) => T) {
    const db = new DatabaseSync(this.file);
    try {
      db.exec('PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=250;' +
        ' CREATE TABLE IF NOT EXISTS external_reports (' +
        ' id TEXT PRIMARY KEY, scope TEXT NOT NULL, imported_at TEXT NOT NULL, metadata TEXT NOT NULL, markdown TEXT NOT NULL) STRICT;' +
        ' CREATE INDEX IF NOT EXISTS external_reports_order ON external_reports(scope,imported_at DESC,id DESC)');
      return operation(db);
    } finally { db.close(); }
  }

  save(scope: string, metadata: ReportMetadata, markdown: string) {
    if (!markdown.trim() || Buffer.byteLength(markdown) > maxImportBytes) {
      throw new WieError('REPORT_SIZE', 'Selecciona un informe no vacío de hasta 256 KiB.');
    }
    const clean = cleanScriptLiteral(markdown);
    if (clean !== markdown) throw new WieError('REPORT_REVIEW', 'Revisa y elimina las credenciales o datos sensibles detectados en el informe.');
    const id = randomUUID();
    const importedAt = new Date().toISOString();
    this.#read(db => db.prepare('INSERT INTO external_reports VALUES (?,?,?,?,?)')
      .run(id, scope, importedAt, JSON.stringify(metadata), markdown));
    return { id, importedAt };
  }

  list(scope: string, offset: number) {
    const limit = 25;
    const rows = this.#read(db => db.prepare('SELECT id,imported_at,metadata FROM external_reports WHERE scope=?' +
      ' ORDER BY imported_at DESC,id DESC LIMIT ? OFFSET ?').all(scope, limit + 1, offset));
    return { rows: rows.slice(0, limit).map(header), next: rows.length > limit ? offset + limit : null };
  }

  get(scope: string, id: string) {
    const row = this.#read(db => db.prepare('SELECT id,imported_at,metadata,markdown FROM external_reports WHERE scope=? AND id=?').get(scope, id));
    if (!row) throw new WieError('REPORT_NOT_FOUND', 'El informe no pertenece a la base seleccionada.');
    return { ...header(row), markdown: String(row.markdown) };
  }
}

function header(row: Record<string, unknown>): ReportHeader {
  return { ...(JSON.parse(String(row.metadata)) as ReportMetadata), id: String(row.id), importedAt: String(row.imported_at), origin: 'external_manual' };
}

export function safeExternalExport(report: ReturnType<ExternalReports['get']>) {
  return '# Informe externo de investigación WIE\n\n' +
    'Origen manual. Las conclusiones del informe requieren verificación independiente.\n\n' +
    JSON.stringify(report, (key, value: unknown) => key === 'markdown' ? undefined : value, 2)
      .split('\n').map(line => '    ' + line).join('\n') + '\n\n' +
    report.markdown.split(/\r\n|[\n\r]/).map(line => '    ' + line).join('\n') + '\n';
}
