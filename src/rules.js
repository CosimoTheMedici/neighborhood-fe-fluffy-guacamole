// Access rules for dashboard documents. Same model as the original dashboards:
//   level: view (1) < interact (2) < admin (3) < owner (4)
//   {self} matches the signed-in user's own id.
// Staff roles: owner -> owner, admin/treasurer -> admin (full read/write).
// Members (anonymous sessions) -> interact; they only reach the member sign-in documents and chat.
export const LEVEL = { view: 1, interact: 2, admin: 3, owner: 4 };

export const RULES = [
  { path: '', read: 'admin', write: 'admin' },
  { path: 'chat', read: 'view', write: 'admin' },
  { path: 'chat/{self}', read: 'view', write: 'interact' },
  { path: 'access', read: 'admin', write: 'admin' },
  { path: 'access/{self}', read: 'view', write: 'interact' },
  { path: 'portal', read: 'admin', write: 'admin' },
  { path: 'portal/{self}', read: 'view', write: 'admin' },
];

export function levelOf(role) {
  if (role === 'owner') return LEVEL.owner;
  if (role === 'admin' || role === 'treasurer') return LEVEL.admin;
  if (role === 'member') return LEVEL.interact;
  return 0;
}

const segs = (p) => String(p || '').split('/').filter(Boolean);

function matches(rule, parts, uid) {
  const rp = segs(rule.path);
  if (rp.length > parts.length) return false;
  for (let i = 0; i < rp.length; i++) {
    if (rp[i] === '{self}') { if (parts[i] !== uid) return false; }
    else if (rp[i] !== parts[i]) return false;
  }
  return true;
}

export function ruleFor(path, uid) {
  const parts = segs(path);
  let best = null;
  for (const r of RULES) {
    if (matches(r, parts, uid) && (!best || segs(r.path).length > segs(best.path).length)) best = r;
  }
  return best;
}

export function can(op, path, user) {
  if (!user) return false;
  const r = ruleFor(path, user.uid);
  if (!r) return false;
  return levelOf(user.role) >= LEVEL[op === 'read' ? r.read : r.write];
}

export const validPath = (p) => /^[A-Za-z0-9_\-.~:@+]{1,200}(\/[A-Za-z0-9_\-.~:@+]{1,200}){0,6}$/.test(p) && !segs(p).some((s) => s === '.' || s === '..');
