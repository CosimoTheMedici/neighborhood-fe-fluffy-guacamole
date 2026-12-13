import express from 'express';
import crypto from 'node:crypto';
import rateLimit from 'express-rate-limit';
import { config } from './config.js';
import { pool, audit } from './db.js';
import {
  signStaff, signMember, newMemberUid, readToken, requireUser, requireStaff, requireOwner,
  hashPassword, checkPassword, passwordProblem, cookieOptions, findUserById, DUMMY_HASH,
} from './auth.js';
import { can, validPath } from './rules.js';
import { getDoc, listCollection, collectionSignature, writeDoc, deleteDoc, snapshotLedger, rebuildProjection } from './store.js';

export const api = express.Router();
const appIds = new Set(config.apps.map((a) => a.id));
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const actorOf = (u) => (u ? `${u.role}:${u.uid}` : null);

function appGuard(req, res, next) {
  if (!appIds.has(req.params.app)) return res.status(404).json({ error: 'unknown_app' });
  next();
}

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false, message: { error: 'too_many_attempts' } });

// ---------- auth ----------
api.post('/auth/login', loginLimiter, wrap(async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'missing_fields' });
  const [rows] = await pool.query('SELECT * FROM users WHERE username = ? AND active = 1', [String(username).trim().toLowerCase()]);
  const u = rows[0];
  const bad = () => res.status(401).json({ error: 'invalid_credentials' });
  if (!u) { await checkPassword(String(password), DUMMY_HASH); return bad(); }
  if (u.locked_until && new Date(u.locked_until) > new Date()) { await checkPassword(String(password), DUMMY_HASH); return res.status(429).json({ error: 'locked', until: u.locked_until }); }
  if (!(await checkPassword(String(password), u.password_hash))) {
    const fails = u.failed_logins + 1;
    await pool.query('UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?', [fails >= 5 ? 0 : fails, fails >= 5 ? new Date(Date.now() + 15 * 60 * 1000) : null, u.id]);
    await audit('user:' + u.id, null, 'login_failed', u.username);
    return bad();
  }
  await pool.query('UPDATE users SET failed_logins = 0, locked_until = NULL, last_login = NOW() WHERE id = ?', [u.id]);
  const token = signStaff(u);
  res.cookie('ledger_token', token, cookieOptions(config.staffTokenHours * 3600 * 1000));
  await audit('user:' + u.id, null, 'login', u.username);
  res.json({ token, user: { id: u.id, username: u.username, name: u.display_name, role: u.role, mustChange: !!u.must_change } });
}));

// Anonymous member session: gives the browser a stable id. Real member sign-in
// (member number + password) happens inside the dashboard and is confirmed by the treasurer.
api.post('/auth/member-session', loginLimiter, (req, res) => {
  const prev = readToken(req) || (req.body && req.body.token ? readToken({ headers: { authorization: 'Bearer ' + req.body.token } }) : null);
  const uid = prev && prev.role === 'member' ? prev.uid : newMemberUid();
  const token = signMember(uid);
  res.cookie('ledger_token', token, cookieOptions(config.memberTokenDays * 86400 * 1000));
  res.json({ token, user: { id: uid, name: '', role: 'member' } });
});

api.post('/auth/logout', (_req, res) => { res.clearCookie('ledger_token', { path: '/' }); res.json({ ok: true }); });

api.get('/auth/me', requireUser, wrap(async (req, res) => {
  if (req.user.role === 'member') return res.json({ user: { id: req.user.uid, name: '', role: 'member' } });
  const u = await findUserById(req.user.sid);
  if (!u) return res.status(401).json({ error: 'sign_in_required' });
  res.json({ user: { id: u.id, username: u.username, name: u.display_name, role: u.role, mustChange: !!u.must_change } });
}));

api.post('/auth/change-password', requireStaff, wrap(async (req, res) => {
  const { current, next } = req.body || {};
  const u = await findUserById(req.user.sid);
  if (!u || !(await checkPassword(String(current || ''), u.password_hash))) return res.status(400).json({ error: 'wrong_current_password' });
  const problem = passwordProblem(next);
  if (problem) return res.status(400).json({ error: 'weak_password', message: problem });
  await pool.query('UPDATE users SET password_hash = ?, must_change = 0 WHERE id = ?', [await hashPassword(next), u.id]);
  await audit(actorOf(req.user), null, 'password_changed', u.username);
  res.json({ ok: true });
}));

// ---------- users (owner only) ----------
api.get('/users', requireOwner, wrap(async (_req, res) => {
  const [rows] = await pool.query('SELECT id, username, display_name AS name, role, active, must_change AS mustChange, last_login AS lastLogin FROM users ORDER BY id');
  res.json({ users: rows });
}));
api.post('/users', requireOwner, wrap(async (req, res) => {
  const { username, name, role, password } = req.body || {};
  const un = String(username || '').trim().toLowerCase();
  if (!/^[a-z0-9._-]{3,40}$/.test(un)) return res.status(400).json({ error: 'bad_username', message: 'Username: 3-40 letters, numbers, dot, dash or underscore.' });
  if (!['owner', 'admin', 'treasurer'].includes(role)) return res.status(400).json({ error: 'bad_role' });
  const problem = passwordProblem(password);
  if (problem) return res.status(400).json({ error: 'weak_password', message: problem });
  try {
    const [r] = await pool.query('INSERT INTO users (username, display_name, role, password_hash, must_change) VALUES (?,?,?,?,1)', [un, String(name || un).slice(0, 120), role, await hashPassword(password)]);
    await audit(actorOf(req.user), null, 'user_created', `${un} (${role})`);
    res.json({ id: r.insertId });
  } catch (e) {
    if (e.code === 'ER_DUP_ENTRY') return res.status(409).json({ error: 'username_taken' });
    throw e;
  }
}));
api.patch('/users/:id', requireOwner, wrap(async (req, res) => {
  const id = Number(req.params.id);
  const { password, role, active, name } = req.body || {};
  const [rows] = await pool.query('SELECT * FROM users WHERE id = ?', [id]);
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  if (id === req.user.sid && (active === false || (role && role !== 'owner'))) return res.status(400).json({ error: 'cannot_demote_self' });
  if (password !== undefined) {
    const problem = passwordProblem(password);
    if (problem) return res.status(400).json({ error: 'weak_password', message: problem });
    await pool.query('UPDATE users SET password_hash = ?, must_change = 1, failed_logins = 0, locked_until = NULL WHERE id = ?', [await hashPassword(password), id]);
  }
  if (role !== undefined) { if (!['owner', 'admin', 'treasurer'].includes(role)) return res.status(400).json({ error: 'bad_role' }); await pool.query('UPDATE users SET role = ? WHERE id = ?', [role, id]); }
  if (active !== undefined) await pool.query('UPDATE users SET active = ? WHERE id = ?', [active ? 1 : 0, id]);
  if (name !== undefined) await pool.query('UPDATE users SET display_name = ? WHERE id = ?', [String(name).slice(0, 120), id]);
  await audit(actorOf(req.user), null, 'user_updated', rows[0].username);
  res.json({ ok: true });
}));

api.post('/users/profiles', requireUser, wrap(async (req, res) => {
  const ids = Array.isArray(req.body && req.body.ids) ? req.body.ids.slice(0, 64) : [];
  const staff = ids.filter((i) => /^s_\d+$/.test(i)).map((i) => Number(i.slice(2)));
  const out = {};
  ids.forEach((i) => { out[i] = { name: '' }; });
  if (staff.length) {
    const [rows] = await pool.query('SELECT id, display_name FROM users WHERE id IN (?)', [staff]);
    rows.forEach((r) => { out['s_' + r.id] = { name: r.display_name }; });
  }
  res.json({ profiles: out });
}));

// ---------- apps ----------
api.get('/apps', requireStaff, (_req, res) => res.json({ apps: config.apps }));
api.get('/apps/public', (_req, res) => res.json({ apps: config.apps.map(({ id, name }) => ({ id, name })) }));

// ---------- documents ----------
const docPath = (req) => String(req.query.path || '');

api.get('/apps/:app/doc', appGuard, requireUser, wrap(async (req, res) => {
  const p = docPath(req);
  if (!validPath(p)) return res.status(400).json({ error: 'bad_path' });
  if (!can('read', p, req.user)) return res.status(403).json({ error: 'permission_denied' });
  const doc = await getDoc(req.params.app, p);
  if (req.query.v && Number(req.query.v) === doc.version) return res.json({ unchanged: true, version: doc.version });
  res.json(doc);
}));

api.put('/apps/:app/doc', appGuard, requireUser, wrap(async (req, res) => {
  const p = docPath(req);
  if (!validPath(p)) return res.status(400).json({ error: 'bad_path' });
  if (!can('write', p, req.user)) return res.status(403).json({ error: 'permission_denied' });
  const mode = req.body && req.body.mode === 'update' ? 'update' : 'set';
  const data = req.body && req.body.data;
  if (!data || typeof data !== 'object' || Array.isArray(data)) return res.status(400).json({ error: 'bad_data' });
  try {
    const out = await writeDoc(req.params.app, p, mode, data, actorOf(req.user));
    if (p === 'ledger/main') {
      const js = JSON.stringify(out.data);
      snapshotLedger(req.params.app, p, out.version, js, actorOf(req.user)).catch((e) => console.error('[snapshot]', e.message));
      rebuildProjection(req.params.app, out.data && out.data.state).catch(() => {});
    }
    res.json({ ok: true, version: out.version });
  } catch (e) {
    if (e.status === 404) return res.status(404).json({ error: 'not_found' });
    throw e;
  }
}));

api.delete('/apps/:app/doc', appGuard, requireUser, wrap(async (req, res) => {
  const p = docPath(req);
  if (!validPath(p)) return res.status(400).json({ error: 'bad_path' });
  if (!can('write', p, req.user)) return res.status(403).json({ error: 'permission_denied' });
  await deleteDoc(req.params.app, p);
  res.json({ ok: true });
}));

api.get('/apps/:app/collection', appGuard, requireUser, wrap(async (req, res) => {
  const name = String(req.query.name || '');
  if (!validPath(name)) return res.status(400).json({ error: 'bad_path' });
  if (!can('read', name, req.user)) return res.status(403).json({ error: 'permission_denied' });
  const sig = await collectionSignature(req.params.app, name);
  if (req.query.sig && req.query.sig === sig) return res.json({ unchanged: true, sig });
  const docs = (await listCollection(req.params.app, name)).filter((x) => can('read', `${name}/${x.id}`, req.user));
  res.json({ docs, sig });
}));

// ---------- assets (documents uploaded in the dashboards) ----------
const rawBody = express.raw({ type: () => true, limit: '20mb' });
const ALLOWED = /^(image\/(png|jpe?g|gif|webp)|application\/pdf|text\/(plain|csv)|application\/(vnd\.openxmlformats-officedocument\.[a-z.]+|msword|vnd\.ms-excel|zip))$/;

api.post('/apps/:app/assets', appGuard, requireStaff, rawBody, wrap(async (req, res) => {
  const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (!ALLOWED.test(type)) return res.status(415).json({ error: 'unsupported_type' });
  if (!Buffer.isBuffer(req.body) || !req.body.length) return res.status(400).json({ error: 'empty' });
  const id = crypto.randomBytes(16).toString('hex');
  let name = 'file';
  try { name = decodeURIComponent(String(req.headers['x-filename'] || 'file')).replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 255) || 'file'; } catch { /* keep default */ }
  await pool.query('INSERT INTO assets (id, app, filename, content_type, size_bytes, data, uploaded_by) VALUES (?,?,?,?,?,?,?)', [id, req.params.app, name, type, req.body.length, req.body, actorOf(req.user)]);
  res.json({ id, url: '/_blob/' + id, sizeBytes: req.body.length, contentType: type });
}));

api.delete('/apps/:app/assets/:id', appGuard, requireStaff, wrap(async (req, res) => {
  await pool.query('DELETE FROM assets WHERE id = ? AND app = ?', [req.params.id, req.params.app]);
  res.json({ ok: true });
}));

export const blobRoute = wrap(async (req, res) => {
  const p = readToken(req);
  if (!p || !['owner', 'admin', 'treasurer'].includes(p.role)) return res.status(401).send('Sign in required');
  if (!/^[a-f0-9]{32}$/.test(req.params.id)) return res.status(404).end();
  const [rows] = await pool.query('SELECT filename, content_type, data FROM assets WHERE id = ?', [req.params.id]);
  if (!rows[0]) return res.status(404).end();
  res.set('Content-Type', rows[0].content_type);
  const inlineOk = /^(image\/(png|jpe?g|gif|webp)|application\/pdf)$/.test(rows[0].content_type);
  res.set('Content-Disposition', `${inlineOk ? 'inline' : 'attachment'}; filename*=UTF-8''${encodeURIComponent(rows[0].filename)}`);
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('Content-Security-Policy', "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'");
  res.set('Cache-Control', 'private, max-age=3600');
  res.send(rows[0].data);
});

// ---------- backup / restore (staff export, owner restore) ----------
api.get('/apps/:app/export', appGuard, requireStaff, wrap(async (req, res) => {
  const [rows] = await pool.query('SELECT path, data FROM documents WHERE app = ? ORDER BY path', [req.params.app]);
  const docs = {};
  rows.forEach((r) => { docs[r.path] = JSON.parse(r.data); });
  res.set('Content-Disposition', `attachment; filename="${req.params.app}-backup-${new Date().toISOString().slice(0, 10)}.json"`);
  res.json({ app: req.params.app, exportedAt: new Date().toISOString(), docs });
}));

api.get('/apps/:app/versions', appGuard, requireOwner, wrap(async (req, res) => {
  const [rows] = await pool.query('SELECT id, version, saved_by AS savedBy, saved_at AS savedAt, CHAR_LENGTH(data) AS bytes FROM document_versions WHERE app = ? AND path = ? ORDER BY id DESC LIMIT 100', [req.params.app, 'ledger/main']);
  res.json({ versions: rows });
}));

api.post('/apps/:app/versions/:id/restore', appGuard, requireOwner, wrap(async (req, res) => {
  const [rows] = await pool.query('SELECT data FROM document_versions WHERE id = ? AND app = ?', [Number(req.params.id), req.params.app]);
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  const cur = await getDoc(req.params.app, 'ledger/main');
  if (cur.exists) await pool.query('INSERT INTO document_versions (app, path, version, data, saved_by) VALUES (?,?,?,?,?)', [req.params.app, 'ledger/main', cur.version, JSON.stringify(cur.data), 'before-restore']);
  const data = JSON.parse(rows[0].data);
  const out = await writeDoc(req.params.app, 'ledger/main', 'set', data, actorOf(req.user));
  rebuildProjection(req.params.app, data.state).catch(() => {});
  await audit(actorOf(req.user), req.params.app, 'ledger_restored', 'snapshot ' + req.params.id);
  res.json({ ok: true, version: out.version });
}));

api.get('/health', wrap(async (_req, res) => { await pool.query('SELECT 1'); res.json({ ok: true }); }));
