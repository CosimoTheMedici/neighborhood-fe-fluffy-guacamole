// Writes the current ledger from MySQL to a seed file, so you can snapshot live data and re-load it elsewhere.
//   npm run seed:export                     -> db/seed/<app>.json for every app
//   npm run seed:export -- kibues out.json  -> one app, chosen file
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { pool } from './db.js';
import { config } from './config.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const seedDir = process.env.SEED_DIR || path.resolve(here, '../../db/seed');
const [only, outFile] = process.argv.slice(2);
for (const a of config.apps.filter((x) => !only || x.id === only)) {
  const [rows] = await pool.query('SELECT data FROM documents WHERE app = ? AND path = ?', [a.id, 'ledger/main']);
  if (!rows[0]) { console.log(a.id + ': no ledger yet'); continue; }
  const data = typeof rows[0].data === 'string' ? JSON.parse(rows[0].data) : rows[0].data;
  const st = data.state || {};
  const safe = { ...data, state: { ...st, creds: {}, access: {}, links: {} } }; // never export member passwords or sign-in links
  const file = outFile || path.join(seedDir, a.id + '.json');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ app: a.id, note: 'Exported ' + new Date().toISOString(), docs: { 'ledger/main': safe } }, null, 1));
  console.log(`${a.id}: ${(st.members || []).length} members, ${(st.payments || []).length} payments -> ${file}`);
}
await pool.end();
