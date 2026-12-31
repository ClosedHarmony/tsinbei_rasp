import { randomBytes, createHash } from 'node:crypto';
import { verifyAssertion, verifyAttestation } from 'node-app-attest';

function required(value) {
  if (typeof value !== 'string' || !value.trim() || value.length > 1024) {
    throw new TypeError('Missing or invalid server context');
  }
  return value;
}

function digest(...values) {
  return createHash('sha256').update(JSON.stringify(values.map(required))).digest('hex');
}

// Supply a dedicated autocommit SQLite connection. Scope comes from the authenticated host.
export function appleVerifier(db, { teamIdentifier, bundleIdentifier }) {
  const app = digest(teamIdentifier, bundleIdentifier);
  const identity = { teamIdentifier, bundleIdentifier };
  db.exec(`
    CREATE TABLE IF NOT EXISTS apple_keys (
      app TEXT, id TEXT, owner TEXT NOT NULL, pem TEXT NOT NULL, counter INTEGER NOT NULL,
      PRIMARY KEY(app, id)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS apple_challenges (
      token TEXT PRIMARY KEY, binding TEXT NOT NULL, expires INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS apple_expiry ON apple_challenges(expires);
  `);
  const scope = ({ account, session, operation }, keyId) =>
    digest(app, account, session, operation, keyId === undefined ? 'enroll' : 'assert',
      keyId === undefined ? '-' : required(keyId));
  function issue(context, keyId) {
    const binding = scope(context, keyId);
    const challenge = randomBytes(32);
    db.prepare('DELETE FROM apple_challenges WHERE expires <= unixepoch()').run();
    db.prepare('INSERT INTO apple_challenges VALUES (?, ?, unixepoch()+90)')
      .run(digest(challenge.toString('base64')), binding);
    return challenge;
  }
  function consume(context, challenge, proof, keyId) {
    if (!Buffer.isBuffer(proof) || !proof.length || proof.length > 65536 ||
        !Buffer.isBuffer(challenge) || challenge.length !== 32) throw new Error('Invalid proof input');
    const consumed = db.prepare(`DELETE FROM apple_challenges
      WHERE token=? AND binding=? AND expires > unixepoch()`)
      .run(digest(challenge.toString('base64')), scope(context, keyId));
    if (consumed.changes !== 1) throw new Error('Invalid or expired challenge');
  }
  function enroll(context, { challenge, proof, keyId }) {
    required(keyId);
    consume(context, challenge, proof);
    const { publicKey } = verifyAttestation({ ...identity, keyId, attestation: proof,
      challenge, allowDevelopmentEnvironment: false });
    db.prepare('INSERT INTO apple_keys VALUES (?, ?, ?, ?, 0)')
      .run(app, keyId, digest(context.account), publicKey);
    return keyId;
  }
  function assertOperation(context, { challenge, proof, keyId }) {
    required(keyId);
    consume(context, challenge, proof, keyId);
    const args = [app, keyId, digest(context.account)];
    const key = db.prepare('SELECT pem, counter FROM apple_keys WHERE app=? AND id=? AND owner=?').get(...args);
    if (!key) throw new Error('Unknown key');
    const { signCount } = verifyAssertion({ ...identity, assertion: proof, payload: challenge,
      publicKey: key.pem, signCount: key.counter });
    const updated = db.prepare(`UPDATE apple_keys SET counter=?
      WHERE app=? AND id=? AND owner=? AND pem=? AND counter=?`)
      .run(signCount, ...args, key.pem, key.counter);
    if (updated.changes !== 1) throw new Error('Concurrent key update');
    return { operation: context.operation, signCount };
  }
  return { issue, enroll, assertOperation };
}
