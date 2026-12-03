import { copyFileSync, mkdirSync } from 'node:fs';

const output = new URL('../../dist/src/desktop/ui/', import.meta.url);
mkdirSync(output, { recursive: true });
for (const file of ['index.html', 'style.css']) copyFileSync(new URL('./ui/' + file, import.meta.url), new URL(file, output));
