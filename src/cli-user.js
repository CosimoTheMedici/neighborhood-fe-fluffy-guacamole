// Usage: npm run user:add -- <username> <password> [role=treasurer] ["Display Name"]
import { pool, migrate } from './db.js';
import { hashPassword, passwordProblem } from './auth.js';

const [username, password, role = 'treasurer', ...nameParts] = process.argv.slice(2);
if (!username || !password) { console.error('Usage: npm run user:add -- <username> <password> [owner|admin|treasurer] ["Display Name"]'); process.exit(1); }
if (!['owner', 'admin', 'treasurer'].includes(role)) { console.error('Role must be owner, admin or treasurer.'); process.exit(1); }
const problem = passwordProblem(password);
if (problem) { console.error(problem); process.exit(1); }
await migrate();
const name = nameParts.join(' ') || username;
await pool.query(
  'INSERT INTO users (username, display_name, role, password_hash, must_change) VALUES (?,?,?,?,1) ON DUPLICATE KEY UPDATE password_hash = VALUES(password_hash), role = VALUES(role), display_name = VALUES(display_name), must_change = 1, active = 1, failed_logins = 0, locked_until = NULL',
  [username.toLowerCase(), name, role, await hashPassword(password)],
);
console.log(`User "${username}" saved with role ${role}. They must change the password at first sign-in.`);
await pool.end();
