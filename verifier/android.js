import { CachedRevocationList, verifyAndroidKeyAttestation } from '@attestkit/verifier';
import { X509Certificate } from 'node:crypto';
import { challenges, digest } from './challenges.js';

export function androidVerifier(db, { packageName, signingCertDigests, trustedRoots,
  revocations = new CachedRevocationList() }) {
  if (!Array.isArray(signingCertDigests) || !signingCertDigests.length ||
      !signingCertDigests.every(d => typeof d === 'string' && /^[a-f0-9]{64}$/i.test(d)) ||
      !Array.isArray(trustedRoots) || !trustedRoots.length || !(revocations instanceof CachedRevocationList)) {
    throw new TypeError('Missing Android trust configuration');
  }
  const roots = trustedRoots.map(root => new X509Certificate(root).raw);
  const pins = [...signingCertDigests].sort();
  const { issue, take } = challenges(db, 'android', digest(packageName, ...pins));
  async function verify(context, { challenge, chain }) {
    if (!Array.isArray(chain) || chain.length < 2 || chain.length > 10 ||
        !chain.every(der => Buffer.isBuffer(der) && der.length > 0 && der.length <= 16384)) {
      throw new TypeError('Invalid Android certificate chain');
    }
    const revocationList = await revocations.get();
    take(context, challenge);
    const result = verifyAndroidKeyAttestation({ certificateChain: chain, challenge,
      packageName, signingCertDigests: pins, trustedRoots: roots, revocationList,
      allowedSecurityLevels: ['TrustedEnvironment', 'StrongBox'],
      allowedBootStates: ['Verified'], requireLockedBootloader: true });
    if (!result.appIdTrusted) throw new Error('Untrusted app identity');
    return { operation: context.operation, securityLevel: result.securityLevel };
  }
  return { issue: context => issue(context), verify };
}
