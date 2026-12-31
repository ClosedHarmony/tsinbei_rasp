import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { rootCertificates } from 'node:tls';
import { X509Certificate } from 'node:crypto';
import { CachedRevocationList } from '@attestkit/verifier';
import { androidVerifier } from './android.js';

test('unrelated X.509 certificates cannot authorize an operation or reuse a challenge', async t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  const context = { account: 'a', session: 's', operation: 'approve:42' };
  const config = { packageName: 'org.example.test', signingCertDigests: ['ab'.repeat(32)],
    trustedRoots: [rootCertificates[0]], revocations: new CachedRevocationList({
      fetchImpl: async () => Response.json({ entries: {} }),
    }) };
  assert.throws(() => androidVerifier(db, { ...config, revocations: false }));
  const api = androidVerifier(db, config);
  const input = { challenge: api.issue(context), chain: rootCertificates.slice(1, 3).map(c => new X509Certificate(c).raw) };
  await assert.rejects(api.verify({ ...context, session: 'other' }, input), /challenge/);
  await assert.rejects(api.verify(context, input), { code: 'ROOT_UNTRUSTED' });
  await assert.rejects(api.verify(context, input), /challenge/);
});
