import { challenges, digest, required } from './challenges.js';
import { verifyAssertion, verifyAttestation } from 'node-app-attest';

// Supply a dedicated autocommit SQLite connection. Scope comes from the authenticated host.
export function appleVerifier(db, { teamIdentifier, bundleIdentifier }) {
  const app = digest(teamIdentifier, bundleIdentifier);
  const identity = { teamIdentifier, bundleIdentifier };
  db.exec(`
    CREATE TABLE IF NOT EXISTS apple_keys (
      app TEXT, id TEXT, owner TEXT NOT NULL, pem TEXT NOT NULL, counter INTEGER NOT NULL,
      PRIMARY KEY(app, id)
    ) STRICT;
  `);
  const { issue, take } = challenges(db, 'apple', app);
  function consume(context, challenge, proof, keyId) {
    if (!Buffer.isBuffer(proof) || !proof.length || proof.length > 65536) throw new Error('Invalid proof input');
    take(context, challenge, keyId);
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
