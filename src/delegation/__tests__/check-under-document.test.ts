/**
 * Every check of a proof under a DID document a resolver gives is made once more, under a document
 * read anew, when it fails: a delegation as a VC-JWT and with a Data Integrity proof, a grant
 * request, a status list, a credential a Card carries and a deployment a directory answers. The
 * resolver of each case keeps the document of a key its DID has since replaced. The gate's entry
 * notes, and the reads of the library's own resolvers, are held in
 * `middleware/__tests__/changed-key.test.ts`.
 */
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { checkUnderDocument } from '../check-under-document.js';
import { resolveWithinLimits } from '../did-resource-limits.js';
import { verifyGrantRequestSignature } from '../grant-request.js';
import type { DIDDocument, DIDResolver } from '../vc-verifier.types.js';
import { checkVcJwtSignature } from '../vc-jwt-signature.js';
import { verifySignature } from '../vc-verification-checks.js';
import { anAgent, headerOf, payloadFor, serverAt, SHOP, signedBy } from './helpers/grant-requests.js';
import { documentsOf, signedStatusList, webParty, type WebParty } from '../../__tests__/utils/adopter-issuers.js';
import { delegationRecord, signedCredential, signedJwt } from '../../__tests__/utils/delegation-credentials.js';
import { createRealSignatureVerifier } from '../../__tests__/audit/helpers/crypto-helpers.js';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { createAttestationVerifier, createStatusListProofVerifier, signCardCredential } from '../../card/index.js';
import { resolveAgentDeployments } from '../../integrations/spiffe/index.js';
import { world } from '../../integrations/spiffe/__tests__/helpers/deployment.js';
import { createTestIdentity, testDidResolver } from '../../integrations/spiffe/testing.js';

const ISSUER = 'did:web:issuer.example';
const LIST = 'https://issuer.example/status/1';

/** A resolver that keeps the document `kept` gives and reads the one `now` gives anew, counting each. */
function keeping(kept: DIDResolver, now: DIDResolver) {
  return { resolve: vi.fn((did: string) => kept.resolve(did)), resolveAnew: vi.fn((did: string) => now.resolve(did)) };
}

let old: WebParty;
let changed: WebParty;
beforeAll(async () => { [old, changed] = [await webParty(ISSUER), await webParty(ISSUER)]; });

/** Each check, as whether it takes a proof by the changed key: what it is given, and the resolver it is given it with. */
type Case = readonly [string, () => Promise<{ kept: DIDResolver; now: DIDResolver; takes: (didResolver: DIDResolver) => Promise<boolean> }>];
const CASES: readonly Case[] = [
  ['a delegation as a VC-JWT', async () => {
    const jwt = await signedJwt(changed.key, { kid: changed.key.kid });
    return { kept: documentsOf(old), now: documentsOf(changed), takes: async (didResolver) => (await checkVcJwtSignature(jwt, ISSUER, changed.key.kid, didResolver)).valid };
  }],
  ['a delegation with a Data Integrity proof', async () => {
    const credential = await signedCredential(changed.key, { record: delegationRecord(ISSUER) });
    const verifier = createRealSignatureVerifier(new NodeCryptoProvider());
    return { kept: documentsOf(old), now: documentsOf(changed), takes: async (didResolver) => (await verifySignature(credential, didResolver, verifier)).valid };
  }],
  ['a grant request', async () => {
    const [before, after] = [await serverAt(), await serverAt()];
    const request = await signedBy(after.key, headerOf(after.key), payloadFor(await anAgent()));
    const answering = (document: DIDDocument): DIDResolver => ({ resolve: async (did) => (did === SHOP ? document : null) });
    return { kept: answering(before.document), now: answering(after.document), takes: async (didResolver) => (await verifyGrantRequestSignature(request, { didResolver })).valid };
  }],
  ['a status list', async () => {
    const list = await signedStatusList(changed, LIST);
    return { kept: documentsOf(old), now: documentsOf(changed), takes: async (didResolver) => createStatusListProofVerifier({ didResolver })(list) };
  }],
  ['a credential a Card carries', async () => {
    const subject = 'did:web:org.example';
    const vc = await signCardCredential({
      '@context': ['https://www.w3.org/ns/credentials/v2', 'https://kya-os.org/ns/attestation/v1'],
      type: ['VerifiableCredential', 'KYBCredential'], issuer: ISSUER, validFrom: '2026-01-01T00:00:00Z',
      credentialSubject: { id: subject },
    }, changed.signer);
    return {
      kept: documentsOf(old), now: documentsOf(changed),
      takes: async (didResolver) => {
        const verdict = await createAttestationVerifier({ didResolver })({ type: 'KYBCredential', vc }, { subjectDid: subject, trustedIssuers: [ISSUER] });
        return typeof verdict === 'boolean' ? verdict : verdict.verified;
      },
    };
  }],
  ['a deployment a directory answers', async () => {
    const w = await world();
    const after = await createTestIdentity('did:web:acme.example');
    const answers = [await w.deploy({}, after.signer)];
    const directory = { byAgent: async () => answers, byWorkload: async () => answers };
    return {
      kept: w.didResolver, now: testDidResolver(after),
      takes: async (didResolver) => (await resolveAgentDeployments({ agent: w.agent.did }, directory, { ...w.options, didResolver })).length === 1,
    };
  }],
];

describe.each(CASES)('%s, signed by a key its DID has changed to', (_what, prepared) => {
  it('is taken under the document read anew, and read once', async () => {
    const { kept, now, takes } = await prepared();
    const resolver = keeping(kept, now);
    expect(await takes(resolver)).toBe(true);
    expect([resolver.resolve.mock.calls.length, resolver.resolveAnew.mock.calls.length]).toEqual([1, 1]);
  });

  it('is refused by a resolver that cannot read one anew, and by one whose new read fails', async () => {
    const { kept, takes } = await prepared();
    expect(await takes({ resolve: (did) => kept.resolve(did) })).toBe(false);
    expect(await takes(keeping(kept, { resolve: async () => null }))).toBe(false);
    expect(await takes(keeping(kept, { resolve: async () => { throw new Error('the host is down'); } }))).toBe(false);
  });

  it('needs no new read under a document that names its key', async () => {
    const { now, takes } = await prepared();
    const resolver = keeping(now, now);
    expect(await takes(resolver)).toBe(true);
    expect(resolver.resolveAnew).not.toHaveBeenCalled();
  });
});

describe('the answers of one deployment directory', () => {
  it('have a DID read anew once for the question, however many bad ones name it', async () => {
    const w = await world();
    const [after, forger] = [await createTestIdentity('did:web:acme.example'), await createTestIdentity('did:web:acme.example')];
    const answers = [await w.deploy({}, forger.signer), await w.deploy({}, after.signer), await w.deploy({}, forger.signer)];
    const resolver = keeping(w.didResolver, testDidResolver(after));
    const directory = { byAgent: async () => answers, byWorkload: async () => answers };
    expect(await resolveAgentDeployments({ agent: w.agent.did }, directory, { ...w.options, didResolver: resolver })).toHaveLength(1);
    expect([resolver.resolve.mock.calls.length, resolver.resolveAnew.mock.calls.length]).toEqual([1, 1]);
  });
});

describe('checkUnderDocument', () => {
  const invalid = { valid: false } as const;

  it('checks once where the resolver answers the document it keeps, having read it lately', async () => {
    const kept = await resolveWithinLimits(documentsOf(old), ISSUER);
    const answering: DIDResolver = { resolve: async () => (kept.status === 'found' ? kept.document : null) };
    const check = vi.fn(async () => invalid);
    expect(await checkUnderDocument(keeping(answering, answering), ISSUER, undefined, 1_000, check)).toEqual({ checked: invalid });
    expect(check).toHaveBeenCalledTimes(1);
  });

  it('gives the refusal under the document read anew, when that refuses too', async () => {
    const check = async (document: DIDDocument) => ({ valid: false, under: document === old.document ? 'kept' : 'anew' });
    expect(await checkUnderDocument(keeping(documentsOf(old), documentsOf(changed)), ISSUER, undefined, 1_000, check))
      .toEqual({ checked: { valid: false, under: 'anew' } });
  });

  it('reads nothing anew where no document is found', async () => {
    const resolver = keeping({ resolve: async () => null }, documentsOf(changed));
    expect(await checkUnderDocument(resolver, ISSUER, undefined, 1_000, async () => invalid)).toHaveProperty('why');
    expect(resolver.resolveAnew).not.toHaveBeenCalled();
  });

  it('waits for both reads together no longer than one deadline, and keeps the first refusal when the second is late', async () => {
    vi.useFakeTimers();
    try {
      const slow: DIDResolver = {
        resolve: (did) => new Promise((resolve) => setTimeout(() => resolve(old.document.id === did ? old.document : null), 700)),
        resolveAnew: () => new Promise(() => undefined),
      };
      let outcome: unknown;
      void checkUnderDocument(slow, ISSUER, undefined, 1_000, async () => invalid).then((settled) => { outcome = settled; });
      await vi.advanceTimersByTimeAsync(999);
      expect(outcome).toBeUndefined();
      await vi.advanceTimersByTimeAsync(1);
      expect(outcome).toEqual({ checked: invalid });
    } finally {
      vi.useRealTimers();
    }
  });
});
