import mysql from 'mysql2/promise';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config } from './config.js';

export const pool = mysql.createPool({
  ...config.db,
  waitForConnections: true,
  connectionLimit: 10,
  charset: 'utf8mb4',
  dateStrings: true,
  maxPreparedStatements: 200,
});

const here = path.dirname(fileURLToPath(import.meta.url));

export async function migrate() {
  // const file = process.env.SCHEMA_FILE || path.resolve(here, '../../db/schema.sql');
  // const sql = fs.readFileSync(file, 'utf8');
  // const statements = sql.split(/;\s*(?:\r?\n|$)/).map((s) => s.replace(/^\s*--.*$/gm, '').trim()).filter(Boolean);
  // for (const st of statements) await pool.query(st);
  // for (const a of config.apps) {
  //   await pool.query('INSERT INTO apps (id, name) VALUES (?, ?) ON DUPLICATE KEY UPDATE name = VALUES(name)', [a.id, a.name]);
  // }
}

export async function audit(actor, app, action, detail) {
  try {
    await pool.query('INSERT INTO audit_log (actor, app, action, detail) VALUES (?,?,?,?)', [actor || null, app || null, action, (detail || '').slice(0, 500)]);
  } catch (e) { console.error('[audit]', e.message); }
}
