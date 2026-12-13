import { pool } from './db.js';

const j = (s) => { try { return JSON.parse(s); } catch { return null; } };

export async function getDoc(app, path) {
  const [rows] = await pool.query('SELECT data, version, updated_at FROM documents WHERE app = ? AND path = ?', [app, path]);
  if (!rows[0]) return { exists: false, version: 0 };
  return { exists: true, data: j(rows[0].data), version: rows[0].version, updatedAt: rows[0].updated_at };
}

export async function listCollection(app, name) {
  const like = name.replace(/[\\%_]/g, '\\$&') + '/%';
  const [rows] = await pool.query('SELECT path, data, version FROM documents WHERE app = ? AND path LIKE ? ORDER BY path', [app, like]);
  const base = name.split('/').length;
  return rows
    .filter((r) => r.path.split('/').length === base + 1)
    .map((r) => ({ id: r.path.split('/').pop(), data: j(r.data), version: r.version }));
}

export async function collectionSignature(app, name) {
  const like = name.replace(/[\\%_]/g, '\\$&') + '/%';
  const [rows] = await pool.query('SELECT COUNT(*) AS n, COALESCE(SUM(version),0) AS v, COALESCE(MAX(UNIX_TIMESTAMP(updated_at)),0) AS t FROM documents WHERE app = ? AND path LIKE ?', [app, like]);
  return `${rows[0].n}.${rows[0].v}.${rows[0].t}`;
}

function applyUpdate(base, patch) {
  const out = { ...(base || {}) };
  for (const [k, v] of Object.entries(patch || {})) {
    if (v && typeof v === 'object' && !Array.isArray(v) && v.__delete__ === true) delete out[k];
    else out[k] = v;
  }
  return out;
}

export async function writeDoc(app, path, mode, data, actor) {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.query('SELECT data, version FROM documents WHERE app = ? AND path = ? FOR UPDATE', [app, path]);
    let next, version;
    if (!rows[0]) {
      if (mode === 'update') { await conn.rollback(); const e = new Error('not_found'); e.status = 404; throw e; }
      next = data; version = 1;
      await conn.query('INSERT INTO documents (app, path, data, version, updated_by) VALUES (?,?,?,?,?)', [app, path, JSON.stringify(next), version, actor]);
    } else {
      next = mode === 'update' ? applyUpdate(j(rows[0].data), data) : data;
      version = rows[0].version + 1;
      await conn.query('UPDATE documents SET data = ?, version = ?, updated_by = ? WHERE app = ? AND path = ?', [JSON.stringify(next), version, actor, app, path]);
    }
    await conn.commit();
    return { version, data: next };
  } catch (e) {
    try { await conn.rollback(); } catch { /* ignore */ }
    throw e;
  } finally { conn.release(); }
}

export async function deleteDoc(app, path) {
  const [r] = await pool.query('DELETE FROM documents WHERE app = ? AND path = ?', [app, path]);
  return r.affectedRows > 0;
}

// ---- ledger snapshots + SQL projection ----
const lastSnap = new Map();
export async function snapshotLedger(app, path, version, dataJson, actor) {
  const key = app + '|' + path, now = Date.now();
  if (now - (lastSnap.get(key) || 0) < 5 * 60 * 1000) return;
  lastSnap.set(key, now);
  await pool.query('INSERT INTO document_versions (app, path, version, data, saved_by) VALUES (?,?,?,?,?)', [app, path, version, dataJson, actor]);
  await pool.query(
    'DELETE FROM document_versions WHERE app = ? AND path = ? AND id NOT IN (SELECT id FROM (SELECT id FROM document_versions WHERE app = ? AND path = ? ORDER BY id DESC LIMIT 200) t)',
    [app, path, app, path],
  );
}

const d = (v) => (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}/.test(v) ? v.slice(0, 10) : null);
const n = (v) => (Number.isFinite(+v) ? +v : 0);
const s = (v, m) => (v == null ? null : String(v).slice(0, m));

export async function rebuildProjection(app, state) {
  if (!state || typeof state !== 'object') return;
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    for (const t of ['ledger_members', 'ledger_payments', 'ledger_expenses', 'ledger_income']) await conn.query(`DELETE FROM ${t} WHERE app = ?`, [app]);
    const bulk = async (sql, rows) => { for (let i = 0; i < rows.length; i += 500) await conn.query(sql, [rows.slice(i, i + 500)]); };
    await bulk('INSERT INTO ledger_members (app, member_id, member_no, name, phone, email, gender, join_date, exit_date, monthly_rate) VALUES ?',
      (state.members || []).map((m) => [app, s(m.id, 40), s(m.no, 20), s(m.name, 160), s(m.phone, 40), s(m.email, 160), m.gender === 'M' || m.gender === 'F' ? m.gender : null, d(m.joinDate), d(m.exitDate), m.rate == null ? null : n(m.rate)]));
    await bulk('INSERT INTO ledger_payments (app, payment_id, member_id, kind, for_month, amount, paid_on, note) VALUES ?',
      (state.payments || []).map((p) => [app, s(p.id, 40), s(p.memberId, 40), s(p.kind, 30), /^\d{4}-\d{2}$/.test(p.month || '') ? p.month : null, n(p.amount), d(p.date), s(p.note, 500)]));
    await bulk('INSERT INTO ledger_expenses (app, expense_id, spent_on, category, description, paid_from, amount) VALUES ?',
      (state.expenses || []).map((e) => [app, s(e.id, 40), d(e.date), s(e.category, 120), s(e.desc, 500), s(e.from, 20), n(e.amount)]));
    await bulk('INSERT INTO ledger_income (app, income_id, received_on, category, description, received_into, amount) VALUES ?',
      (state.income || []).map((i) => [app, s(i.id, 40), d(i.date), s(i.category, 120), s(i.desc, 500), s(i.received, 20), n(i.amount)]));
    await conn.commit();
  } catch (e) {
    try { await conn.rollback(); } catch { /* ignore */ }
    console.error('[projection]', e.message);
  } finally { conn.release(); }
}
