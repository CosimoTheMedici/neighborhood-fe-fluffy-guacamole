import 'dotenv/config';
import crypto from 'node:crypto';

const env = process.env;
let secret = env.JWT_SECRET;
if (!secret || secret.length < 48) {
  if (env.NODE_ENV === 'production') {
    console.error('JWT_SECRET must be set to a random string of at least 48 characters.');
    process.exit(1);
  }
  secret = crypto.randomBytes(48).toString('hex');
  console.warn('[config] JWT_SECRET not set: using a temporary secret (logins reset on restart).');
}

export const config = {
  port: Number(env.PORT || 4000),
  production: env.NODE_ENV === 'production',
  jwtSecret: secret,
  staffTokenHours: Number(env.STAFF_TOKEN_HOURS || 12),
  memberTokenDays: Number(env.MEMBER_TOKEN_DAYS || 30),
  corsOrigin: env.CORS_ORIGIN || '',
  webDir: env.WEB_DIR || '',
  db: {
    host: env.DB_HOST || '127.0.0.1',
    port: Number(env.DB_PORT || 3306),
    user: env.DB_USER || 'ledger',
    password: env.DB_PASSWORD || '',
    database: env.DB_NAME || 'ledger',
  },
  apps: [
    { id: 'neighborhood', name: 'Neighborhood Initiative', blurb: 'Monthly contributions, fines, events, expenses, banking and statements' },
  ],
};
