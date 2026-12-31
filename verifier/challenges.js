import { randomBytes, createHash } from 'node:crypto';

export function required(value) {
  if (typeof value !== 'string' || !value.trim() || value.length > 1024) {
    throw new TypeError('Missing or invalid server context');
  }
  return value;
}

export function digest(...values) {
  return createHash('sha256').update(JSON.stringify(values.map(required))).digest('hex');
}

export function challenges(db, platform, app) {
  db.exec(`CREATE TABLE IF NOT EXISTS rasp_challenges (
      token TEXT PRIMARY KEY, binding TEXT NOT NULL, expires INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS rasp_expiry ON rasp_challenges(expires);`);
  const scope = ({ account, session, operation }, keyId) =>
    digest(platform, app, account, session, operation, keyId === undefined ? 'attest' : 'assert',
      keyId === undefined ? '-' : required(keyId));
  function issue(context, keyId) {
    const binding = scope(context, keyId);
    const challenge = randomBytes(32);
    db.prepare('DELETE FROM rasp_challenges WHERE expires <= unixepoch()').run();
    db.prepare('INSERT INTO rasp_challenges VALUES (?, ?, unixepoch()+90)')
      .run(digest(challenge.toString('base64')), binding);
    return challenge;
  }
  function take(context, challenge, keyId) {
    if (!Buffer.isBuffer(challenge) || challenge.length !== 32) throw new Error('Invalid challenge');
    const consumed = db.prepare(`DELETE FROM rasp_challenges
      WHERE token=? AND binding=? AND expires > unixepoch()`)
      .run(digest(challenge.toString('base64')), scope(context, keyId));
    if (consumed.changes !== 1) throw new Error('Invalid or expired challenge');
  }
  return { issue, take };
}
