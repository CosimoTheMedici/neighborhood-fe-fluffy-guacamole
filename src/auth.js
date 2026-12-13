import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import crypto from 'node:crypto';
import { config } from './config.js';
import { pool } from './db.js';

export function signStaff(u) {
  return jwt.sign({ uid: 's_' + u.id, role: u.role, name: u.display_name, sid: u.id }, config.jwtSecret, { algorithm: 'HS512', expiresIn: config.staffTokenHours + 'h' });
}
export function signMember(uid) {
  return jwt.sign({ uid, role: 'member', name: '' }, config.jwtSecret, { algorithm: 'HS512', expiresIn: config.memberTokenDays + 'd' });
}
export const newMemberUid = () => 'm_' + crypto.randomBytes(12).toString('hex');

export function readToken(req) {
  const h = req.headers.authorization || '';
  let t = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (!t && req.cookies && req.cookies.ledger_token) t = req.cookies.ledger_token;
  if (!t) return null;
  try { return jwt.verify(t, config.jwtSecret, { algorithms: ['HS512'] }); } catch { return null; }
}

// Staff tokens are re-checked against the database on every request, so a deactivated or demoted
// account loses access immediately instead of when its token expires.
export async function auth(req, _res, next) {
  try {
    const p = readToken(req);
    if (!p) { req.user = null; return next(); }
    if (p.role === 'member') { req.user = { uid: p.uid, role: 'member', name: '', sid: null }; return next(); }
    const u = p.sid ? await findUserById(p.sid) : null;
    req.user = u && ['owner', 'admin', 'treasurer'].includes(u.role) ? { uid: 's_' + u.id, role: u.role, name: u.display_name || '', sid: u.id } : null;
    next();
  } catch (e) { next(e); }
}
export const requireUser = (req, res, next) => (req.user ? next() : res.status(401).json({ error: 'sign_in_required' }));
export const requireStaff = (req, res, next) => (req.user && ['owner', 'admin', 'treasurer'].includes(req.user.role) ? next() : res.status(403).json({ error: 'staff_only' }));
export const requireOwner = (req, res, next) => (req.user && req.user.role === 'owner' ? next() : res.status(403).json({ error: 'owner_only' }));

// Used to spend the same time on unknown usernames as on real ones.
export const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', 11);
export const hashPassword = (pw) => bcrypt.hash(pw, 11);
export const checkPassword = (pw, hash) => bcrypt.compare(pw, hash);

export function passwordProblem(pw) {
  if (typeof pw !== 'string' || pw.length < 8) return 'Use at least 8 characters.';
  if (pw.length > 100) return 'Password is too long.';
  if (/^(.)\1+$/.test(pw) || /^(12345678|123456789|1234567890|password|password1|qwertyui|11111111|00000000)$/i.test(pw)) return 'That password is too easy to guess.';
  return '';
}

export function cookieOptions(maxAgeMs) {
  return { httpOnly: true, sameSite: 'strict', secure: config.production && process.env.COOKIE_SECURE !== 'false', maxAge: maxAgeMs, path: '/' };
}

export async function findUserById(id) {
  const [rows] = await pool.query('SELECT * FROM users WHERE id = ? AND active = 1', [id]);
  return rows[0] || null;
}
