/**
 * How `resolveExplained`, through which every issuer and status-list signer DID is resolved, codes
 * a DID it finds no document for (SPEC-ENTITY-CARD.md Appendix D.6).
 */
import { describe, expect, it } from 'vitest';
import { createDidKeyResolver } from '../did-key-resolver.js';
import { resolveExplained } from '../did-resolution-failure.js';
import type { DIDDocument, DIDResolver } from '../vc-verifier.types.js';

const ED25519_DID_KEY = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
const P256_DID_KEY = 'did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169';

/** A resolver that answers `answer` for every DID and records each DID it is asked for. */
function answering(answer: DIDDocument | null): DIDResolver & { asked: string[] } {
  const asked: string[] = [];
  return { asked, resolve: async (did) => { asked.push(did); return answer; } };
}

describe('resolveExplained', () => {
  it.each([
    ['a P-256 key', P256_DID_KEY],
    ['a character base58btc does not use', `${ED25519_DID_KEY.slice(0, -1)}0`],
    ['a multibase other than base58btc', `did:key:u${ED25519_DID_KEY.slice('did:key:z'.length)}`],
    ['an Ed25519 key one byte short', 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2do'],
  ])('finds no document for a did:key of %s, did_invalid from the DID alone, whatever the resolver would answer', async (_, did) => {
    const document: DIDDocument = { id: did, verificationMethod: [], assertionMethod: [] };
    for (const resolver of [answering(null), answering(document)]) {
      expect(await resolveExplained(resolver, did)).toEqual({
        document: null,
        code: 'did_invalid',
        why: ' (the DID is not an Ed25519 did:key whose public key decodes)',
      });
      expect(resolver.asked).toEqual([]);
    }
  });

  it('asks the resolver for a did:key that decodes, and leaves one it finds no document for and says no why of unavailable', async () => {
    const sayingNoWhy = answering(null);
    expect(await resolveExplained(sayingNoWhy, ED25519_DID_KEY)).toMatchObject({ document: null, code: 'did_unavailable' });
    expect(sayingNoWhy.asked).toEqual([ED25519_DID_KEY]);
    const document = await createDidKeyResolver().resolve(ED25519_DID_KEY);
    expect(await resolveExplained(createDidKeyResolver(), ED25519_DID_KEY)).toEqual({ document });
  });
});
