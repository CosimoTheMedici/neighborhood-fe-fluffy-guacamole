// Loads db/seed/*.json into MySQL. Existing documents are kept unless you pass --force.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { pool, migrate, audit } from './db.js';
import { hashPassword } from './auth.js';
import { rebuildProjection } from './store.js';

const force = process.argv.includes('--force');
const here = path.dirname(fileURLToPath(import.meta.url));
const seedDir = process.env.SEED_DIR || path.resolve(here, '../../db/seed');

await migrate();

for (const file of fs.readdirSync(seedDir).filter((f) => f.endsWith('.json')).sort()) {
  const seed = JSON.parse(fs.readFileSync(path.join(seedDir, file), 'utf8'));
  let wrote = 0, kept = 0;
  for (const [p, data] of Object.entries(seed.docs || {})) {
    const [ex] = await pool.query('SELECT version FROM documents WHERE app = ? AND path = ?', [seed.app, p]);
    if (ex[0] && !force) { kept++; continue; }
    if (ex[0]) await pool.query('UPDATE documents SET data = ?, version = version + 1, updated_by = ? WHERE app = ? AND path = ?', [JSON.stringify(data), 'seed', seed.app, p]);
    else await pool.query('INSERT INTO documents (app, path, data, version, updated_by) VALUES (?,?,?,1,?)', [seed.app, p, JSON.stringify(data), 'seed']);
    wrote++;
    if (p === 'ledger/main') await rebuildProjection(seed.app, data.state);
  }
  console.log(`${seed.app}: ${wrote} document(s) written, ${kept} kept (${file})`);
  await audit('seed', seed.app, 'seed', `${wrote} written, ${kept} kept`);
}

const [u] = await pool.query('SELECT COUNT(*) AS n FROM users');
if (!u[0].n) {
  const username = (process.env.SEED_OWNER_USERNAME || 'owner').toLowerCase();
  const generated = !process.env.SEED_OWNER_PASSWORD;
  const password = process.env.SEED_OWNER_PASSWORD || crypto.randomBytes(9).toString('base64url');
  await pool.query('INSERT INTO users (username, display_name, role, password_hash, must_change) VALUES (?,?,?,?,1)', [username, process.env.SEED_OWNER_NAME || 'Owner', 'owner', await hashPassword(password)]);
  console.log('\n=============================================');
  console.log(' Owner account created');
  console.log('   username: ' + username);
  console.log('   password: ' + password + (generated ? '   (generated: save it now)' : ''));
  console.log(' You will be asked to change it at first sign-in.');
  console.log('=============================================\n');
}
await pool.end();
