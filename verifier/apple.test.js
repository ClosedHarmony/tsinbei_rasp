import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encode } from 'cbor2';
import { appleVerifier } from './apple.js';

const identity = { teamIdentifier: 'TESTTEAM01', bundleIdentifier: 'org.example.test' };
const context = { account: 'a', session: 's', operation: 'approve:42' };
const hash = data => createHash('sha256').update(data).digest();

test('malformed enrollment consumes its challenge and never registers a key', t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  const api = appleVerifier(db, identity);
  const input = { keyId: 'test', challenge: api.issue(context), proof: Buffer.of(1) };
  assert.throws(() => api.enroll(context, input), /attestation/i);
  assert.throws(() => api.enroll(context, input), /challenge/);
  assert.equal(db.prepare('SELECT * FROM apple_keys').get(), undefined);
});

test('software P-256 assertion fixture exercises binding, expiration, signature and counter checks', t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  const api = appleVerifier(db, identity);
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const keyId = 'fixture';
  db.prepare('INSERT INTO apple_keys VALUES (?, ?, ?, ?, 0)').run(
    hash(JSON.stringify(Object.values(identity))).toString('hex'), keyId,
    hash(JSON.stringify([context.account])).toString('hex'), publicKey.export({ type: 'spki', format: 'pem' }));
  function fixture(counter) {
    const challenge = api.issue(context, keyId);
    const authenticatorData = Buffer.alloc(37);
    hash('TESTTEAM01.org.example.test').copy(authenticatorData);
    authenticatorData.writeUInt32BE(counter, 33);
    const signature = sign('sha256', hash(Buffer.concat([authenticatorData, hash(challenge)])), privateKey);
    return { challenge, keyId, proof: Buffer.from(encode({
      authenticatorData: new Uint8Array(authenticatorData), signature: new Uint8Array(signature),
    })) };
  }
  const input = fixture(2);
  for (const name of Object.keys(context)) {
    assert.throws(() => api.assertOperation({ ...context, [name]: 'other' }, input), /challenge/);
  }
  assert.throws(() => api.assertOperation(context, { ...input, keyId: 'other' }), /challenge/);
  assert.equal(api.assertOperation(context, input).signCount, 2);
  assert.throws(() => api.assertOperation(context, input), /challenge/);
  assert.throws(() => api.assertOperation(context, fixture(1)), /signCount/);
  assert.throws(() => api.assertOperation(context, { ...fixture(3), proof: input.proof }), /signature/);
  const expired = fixture(4);
  db.exec('UPDATE apple_challenges SET expires = unixepoch()');
  assert.throws(() => api.assertOperation(context, expired), /challenge/);
  assert.equal(api.assertOperation(context, fixture(5)).signCount, 5);
});
