import { describe, it, expect, vi } from 'vitest';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { readFileSync } from 'node:fs';
import { canonicalize } from 'json-canonicalize';
import { createRevocationChecker, evaluateRevocationChain } from '../revocation.js';
import { createStatusListProofVerifier, signStatusListCredential } from '../status-list-proof.js';
import { ed25519SignerFromJwk } from '../proof/signer.js';
import { base58Encode } from '../../utils/base58.js';
import type { DIDDocument, DIDResolver } from '../../delegation/vc-verifier.types.js';
import type { SafeFetch } from '../../utils/safe-fetch.js';
import { logger } from '../../logging/index.js';
import { BIT_SET, codedAs } from '../../__tests__/utils/refusal-coding.js';
import { WITHHELD_SUFFIX } from '../../utils/thrown-words.js';

// ── Fixtures ────────────────────────────────────────────────────────────────

const ISSUER = 'did:web:status.example';
const METHOD = `${ISSUER}#status-1`;
const STATUS_URL = 'https://status.example/lists/1';
const NOW = () => Date.parse('2026-06-30T00:00:00Z');

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const publicJwk = publicKey.export({ format: 'jwk' }) as { kty: string; crv: string; x: string };

function didDocument(method: Record<string, unknown> = { id: METHOD, publicKeyJwk: publicJwk }): DIDDocument {
  return {
    id: ISSUER,
    verificationMethod: [{ type: 'JsonWebKey2020', controller: ISSUER, ...method } as never],
    assertionMethod: [METHOD],
  };
}

function resolverFor(document: DIDDocument | null): DIDResolver {
  return { resolve: async (did) => (did === ISSUER ? document : null) };
}

/** A Bitstring Status List credential with the given indices set (16 KiB list, MSB-first). */
function statusList(revoked: number[], issuer: unknown = ISSUER): Record<string, unknown> {
  const bytes = new Uint8Array(16 * 1024);
  for (const i of revoked) bytes[i >>> 3] = (bytes[i >>> 3] ?? 0) | (0x80 >> (i & 7));
  return {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    id: STATUS_URL,
    type: ['VerifiableCredential', 'BitstringStatusListCredential'],
    issuer,
    validFrom: '2026-01-01T00:00:00Z',
    credentialSubject: {
      id: `${STATUS_URL}#list`,
      type: 'BitstringStatusList',
      statusPurpose: 'revocation',
      encodedList: `u${gzipSync(bytes).toString('base64url')}`,
    },
  };
}

/**
 * eddsa-jcs-2022 written out independently of the module under test. The proof states the
 * document's `@context` unless `options` names another, and the signature covers the one it
 * states, as W3C vc-di-eddsa §3.3.1 step 2 has an issuer do. From 1.22.0 to 1.25.0 this signer,
 * like the library's, signed the document's `@context` without stating it in the proof, a shape a
 * standard verifier refuses.
 */
function signEddsaJcs2022(
  document: Record<string, unknown>,
  options: Record<string, unknown> = {},
): Record<string, unknown> {
  const proof: Record<string, unknown> = {
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    created: '2026-01-01T00:00:00Z',
    verificationMethod: METHOD,
    proofPurpose: 'assertionMethod',
    '@context': document['@context'],
    ...options,
  };
  const hash = (value: unknown) => createHash('sha256').update(canonicalize(value)).digest();
  const signature = sign(null, Buffer.concat([hash(proof), hash(document)]), privateKey);
  return { ...document, proof: { ...proof, proofValue: `z${base58Encode(new Uint8Array(signature))}` } };
}

function jsonFetch(body: unknown): SafeFetch {
  return async () => ({ ok: true, status: 200, json: () => Promise.resolve(body) });
}

const verify = (credential: Record<string, unknown>, document: DIDDocument | null = didDocument()) =>
  createStatusListProofVerifier({ didResolver: resolverFor(document) })(credential);

// ── createStatusListProofVerifier ────────────────────────────────────────────

describe('createStatusListProofVerifier (eddsa-jcs-2022)', () => {
  it('accepts a list signed by a key in its issuer DID document', async () => {
    expect(await verify(signEddsaJcs2022(statusList([5])))).toBe(true);
  });

  // The recorded list states no proof @context but signed the document's in its configuration,
  // the 1.x legacy shape, so it verifies only through the legacy retry (verifiesAsLegacyProof).
  // The lists builders.kya-os.org serves must be re-signed before that retry goes (DEPRECATIONS.md).
  it('accepts a list signed by builders.kya-os.org, an independent signer, once its key is an assertionMethod', async () => {
    const fixture = JSON.parse(
      readFileSync(new URL('./__fixtures__/builders-status-list.json', import.meta.url), 'utf8'),
    ) as { didDocument: DIDDocument; statusListCredential: Record<string, unknown> };
    const verifyWith = (document: DIDDocument) =>
      createStatusListProofVerifier({ didResolver: { resolve: async (did) => (did === document.id ? document : null) } });

    // As recorded, the DID document publishes the list's key in verificationMethod without listing
    // it under assertionMethod, so the proof is refused (Controlled Identifiers v1.0 §3.3).
    expect(await verifyWith(fixture.didDocument)(fixture.statusListCredential)).toBe(false);

    const { verificationMethod } = fixture.statusListCredential.proof as { verificationMethod: string };
    const assertionMethod = [...(fixture.didDocument.assertionMethod ?? []), verificationMethod];
    const verifyList = verifyWith({ ...fixture.didDocument, assertionMethod });
    expect(await verifyList(fixture.statusListCredential)).toBe(true);

    const subject = fixture.statusListCredential.credentialSubject as Record<string, unknown>;
    const altered = { ...fixture.statusListCredential, credentialSubject: { ...subject, statusPurpose: 'suspension' } };
    expect(await verifyList(altered)).toBe(false);
  });

  it('rejects a list whose bits were changed after signing', async () => {
    const signed = signEddsaJcs2022(statusList([5]));
    const cleared = { ...signed, credentialSubject: statusList([]).credentialSubject };
    expect(await verify(cleared)).toBe(false);
  });

  it('rejects a changed proof option, since the options are signed too', async () => {
    const signed = signEddsaJcs2022(statusList([5]));
    const proof = signed.proof as Record<string, unknown>;
    expect(await verify({ ...signed, proof: { ...proof, created: '2027-01-01T00:00:00Z' } })).toBe(false);
  });

  it('rejects a method that does not belong to the list issuer', async () => {
    const signed = signEddsaJcs2022(statusList([5], 'did:web:other.example'));
    expect(await verify(signed)).toBe(false);
  });

  it('reads an { id } issuer and a relative method id', async () => {
    const signed = signEddsaJcs2022(statusList([5], { id: ISSUER, name: 'Status issuer' }));
    const relative = didDocument({ id: '#status-1', publicKeyJwk: publicJwk });
    expect(await verify(signed, relative)).toBe(true);
  });

  it('reads a publicKeyMultibase key', async () => {
    const raw = Buffer.from(publicJwk.x, 'base64url');
    const multibase = `z${base58Encode(new Uint8Array([0xed, 0x01, ...raw]))}`;
    const signed = signEddsaJcs2022(statusList([5]));
    expect(await verify(signed, didDocument({ id: METHOD, publicKeyMultibase: multibase }))).toBe(true);
  });

  it('rejects when the method is not in the DID document, or the DID does not resolve', async () => {
    const signed = signEddsaJcs2022(statusList([5]));
    expect(await verify(signed, didDocument({ id: `${ISSUER}#other`, publicKeyJwk: publicJwk }))).toBe(false);
    expect(await verify(signed, null)).toBe(false);
  });

  it('rejects a key from a different pair', async () => {
    const other = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
    const signed = signEddsaJcs2022(statusList([5]));
    expect(await verify(signed, didDocument({ id: METHOD, publicKeyJwk: other }))).toBe(false);
  });

  it.each([
    ['no proof', (s: Record<string, unknown>) => ({ ...s, proof: undefined })],
    ['a proof set', (s: Record<string, unknown>) => ({ ...s, proof: [s.proof] })],
    ['another cryptosuite', (s: Record<string, unknown>) => ({ ...s, proof: { ...(s.proof as object), cryptosuite: 'eddsa-rdfc-2022' } })],
    ['another proof type', (s: Record<string, unknown>) => ({ ...s, proof: { ...(s.proof as object), type: 'Ed25519Signature2020' } })],
    ['another purpose', (s: Record<string, unknown>) => ({ ...s, proof: { ...(s.proof as object), proofPurpose: 'authentication' } })],
    ['a non-multibase proofValue', (s: Record<string, unknown>) => ({ ...s, proof: { ...(s.proof as object), proofValue: 'not-base58' } })],
    ['an oversized proofValue', (s: Record<string, unknown>) => ({ ...s, proof: { ...(s.proof as object), proofValue: `z${'2'.repeat(5000)}` } })],
  ])('rejects %s', async (_label, mutate) => {
    expect(await verify(mutate(signEddsaJcs2022(statusList([5]))))).toBe(false);
  });

  it('honours a proof @context only as a prefix of the document @context', async () => {
    const list = statusList([5]);
    const context = list['@context'] as string[];
    expect(await verify(signEddsaJcs2022(list, { '@context': context }))).toBe(true);
    const foreign = signEddsaJcs2022(list, { '@context': ['https://example.com/other/v1'] });
    expect(await verify(foreign)).toBe(false);
  });

  it('returns false rather than throwing when the resolver throws, and logs what it said', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const didResolver: DIDResolver = { resolve: async () => { throw new Error('offline'); } };
    const verifyList = createStatusListProofVerifier({ didResolver });
    expect(await verifyList(signEddsaJcs2022(statusList([5])))).toBe(false);
    expect(warn).toHaveBeenCalledWith(`[eddsa-jcs-2022] Resolving ${ISSUER} failed: offline`);
    warn.mockRestore();
  });
});

// ── signStatusListCredential ─────────────────────────────────────────────────

describe('signStatusListCredential', () => {
  const signer = () =>
    ed25519SignerFromJwk({
      did: ISSUER,
      kid: METHOD,
      privateJwk: privateKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string; d: string },
    });

  it('writes the proof the independent signer writes, and the verifier accepts it', async () => {
    const signed = await signStatusListCredential(statusList([5]), await signer(), { created: '2026-01-01T00:00:00Z' });
    expect(signed).toEqual(signEddsaJcs2022(statusList([5])));
    expect(await verify(signed)).toBe(true);
  });

  it('refuses a signer whose key is not under the list issuer', async () => {
    await expect(signStatusListCredential(statusList([5], 'did:web:other.example'), await signer())).rejects.toThrow(
      /is not a verification method of the issuer did:web:other\.example/,
    );
  });

  it('refuses a list whose issuer names no DID, never converting the issuer', async () => {
    for (const issuer of [{ id: 5 }, { id: JSON.parse('{"toString":"x"}') }, [ISSUER]]) {
      await expect(signStatusListCredential(statusList([5], issuer), await signer())).rejects.toThrow(
        new Error(`signer key ${METHOD} is not a verification method of the issuer undefined`),
      );
    }
  });
});

// ── createRevocationChecker with verifyStatusList ────────────────────────────

describe('createRevocationChecker with verifyStatusList', () => {
  const entry = (index: number) => ({ statusListCredential: STATUS_URL, statusListIndex: String(index) });
  const ofIssuer = { credentialIssuer: ISSUER };
  const checker = (list: Record<string, unknown>, verifyStatusList: Parameters<typeof createRevocationChecker>[0]['verifyStatusList']) =>
    createRevocationChecker({ fetch: jsonFetch(list), now: NOW, verifyStatusList });

  it('holds a list that names its issuer as an { id } object to the DID it names', async () => {
    const signed = signEddsaJcs2022(statusList([5], { id: ISSUER, name: 'Status issuer' }));
    const check = checker(signed, (credential) => verify(credential));
    expect(await check(entry(6), ofIssuer)).toEqual({ revoked: false, fresh: true });
    expect(await check(entry(6), { credentialIssuer: 'did:web:other.example' })).toEqual({
      revoked: true,
      fresh: false,
      reason: expect.any(String),
      ...codedAs('status_signer_untrusted'),
    });
  });

  it('reads the bits of a list whose proof verifies', async () => {
    const check = checker(signEddsaJcs2022(statusList([5])), createStatusListProofVerifier({ didResolver: resolverFor(didDocument()) }));
    expect(await check(entry(5), ofIssuer)).toEqual({ revoked: true, fresh: true, ...BIT_SET });
    expect(await check(entry(6), ofIssuer)).toEqual({ revoked: false, fresh: true });
  });

  it('fails closed on a list altered after signing, though its bit reads clear', async () => {
    const signed = signEddsaJcs2022(statusList([5]));
    const cleared = { ...signed, credentialSubject: statusList([]).credentialSubject };
    const verifyStatusList = createStatusListProofVerifier({ didResolver: resolverFor(didDocument()) });
    expect(await checker(cleared, undefined)(entry(5))).toEqual({ revoked: false, fresh: true });
    expect(await checker(cleared, verifyStatusList)(entry(5), ofIssuer)).toEqual({
      revoked: true,
      fresh: false,
      reason: 'status-list proof rejected',
      ...codedAs('status_signer_untrusted'),
    });
  });

  it('hands the verifier the fetched credential and fails closed on false, a throw, or a non-true value', async () => {
    vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const list = statusList([]);
    const seen = vi.fn(() => true);
    expect(await checker(list, seen)(entry(5), ofIssuer)).toEqual({ revoked: false, fresh: true });
    expect(seen).toHaveBeenCalledWith(list);

    const rejected = { revoked: true, fresh: false, reason: 'status-list proof rejected', ...codedAs('status_signer_untrusted') };
    expect(await checker(list, () => false)(entry(5), ofIssuer)).toEqual(rejected);
    expect(await checker(list, () => { throw new Error('bad'); })(entry(5), ofIssuer)).toEqual({
      revoked: true,
      fresh: false,
      reason: `the status list at "${STATUS_URL}" could not be read or checked${WITHHELD_SUFFIX}`,
      ...codedAs('status_unavailable'),
    });
    expect(await checker(list, async () => 'yes' as unknown as boolean)(entry(5), ofIssuer)).toEqual(rejected);
    vi.restoreAllMocks();
  });

  it('fails a chain whose list the verifier rejects', async () => {
    const result = await evaluateRevocationChain([{ entry: entry(5), credentialIssuer: ISSUER }], checker(statusList([]), () => false));
    expect(result.ok).toBe(false);
  });
});

// ── The signer's key, read as SPEC-ENTITY-CARD.md §4.1.2 rule 5(l) reads it (Appendix D.6) ──────

describe('a status list signer\'s key, read as rule 5(l) reads a credential\'s', () => {
  const keyBytes = new Uint8Array(Buffer.from(publicJwk.x, 'base64url'));
  const multikey = `z${base58Encode(new Uint8Array([0xed, 0x01, ...keyBytes]))}`;
  const ofIssuer = { credentialIssuer: ISSUER };
  const entry = { statusListCredential: STATUS_URL, statusListIndex: '6' };
  const checkUnder = (method: Record<string, unknown>, list: Record<string, unknown> = signEddsaJcs2022(statusList([5]))) =>
    createRevocationChecker({
      fetch: jsonFetch(list),
      now: NOW,
      verifyStatusList: createStatusListProofVerifier({ didResolver: resolverFor(didDocument({ id: METHOD, ...method })) }),
    })(entry, ofIssuer);

  it('verifies a list under a Multikey publicKeyMultibase and under a publicKeyBase58', async () => {
    expect(await verify(signEddsaJcs2022(statusList([5])), didDocument({ id: METHOD, publicKeyMultibase: multikey }))).toBe(true);
    expect(await verify(signEddsaJcs2022(statusList([5])), didDocument({ id: METHOD, publicKeyBase58: base58Encode(keyBytes) }))).toBe(true);
  });

  it('refuses as did_invalid a list whose signer states its key as a publicKeyMultibase without the Multikey header, or a null publicKeyJwk first', async () => {
    const invalid = { revoked: true, fresh: false, reason: expect.any(String), ...codedAs('did_invalid') };
    expect(await checkUnder({ publicKeyMultibase: `z${base58Encode(keyBytes)}` })).toEqual(invalid);
    expect(await checkUnder({ publicKeyJwk: null, publicKeyMultibase: multikey })).toEqual(invalid);
  });

  // SPEC-ENTITY-CARD.md Appendix D.6: a signer's document is held to being one of the DID whatever resolver read it.
  it('refuses as did_invalid a list whose signer\'s document names another DID, or lists a method that does not conform, from a resolver that checks neither', async () => {
    const invalid = { revoked: true, fresh: false, reason: expect.any(String), ...codedAs('did_invalid') };
    const checkWith = (document: DIDDocument) =>
      createRevocationChecker({
        fetch: jsonFetch(signEddsaJcs2022(statusList([5]))),
        now: NOW,
        verifyStatusList: createStatusListProofVerifier({ didResolver: resolverFor(document) }),
      })(entry, ofIssuer);
    expect(await checkWith({ ...didDocument(), id: 'did:web:other.example' })).toEqual(invalid);
    const untyped = { id: `${ISSUER}#other`, controller: ISSUER, publicKeyJwk: publicJwk };
    expect(await checkWith({ ...didDocument(), verificationMethod: [...didDocument().verificationMethod!, untyped as never] })).toEqual(invalid);
    expect(await verify(signEddsaJcs2022(statusList([5])), { ...didDocument(), id: 'did:web:other.example' })).toBe(false);
    expect(await checkWith(didDocument())).toEqual({ revoked: false, fresh: true });
  });

  it('reads the first of publicKeyJwk, publicKeyMultibase and publicKeyBase58 a method states, in that order, whatever the others state', async () => {
    const other = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }) as { kty: string; crv: string; x: string };
    const otherBytes = new Uint8Array(Buffer.from(other.x, 'base64url'));
    const list = signEddsaJcs2022(statusList([5]));
    expect(await verify(list, didDocument({ id: METHOD, publicKeyMultibase: multikey, publicKeyJwk: other }))).toBe(false);
    expect(await verify(list, didDocument({ id: METHOD, publicKeyBase58: base58Encode(keyBytes), publicKeyMultibase: `z${base58Encode(new Uint8Array([0xed, 0x01, ...otherBytes]))}` }))).toBe(false);
    expect(await verify(list, didDocument({ id: METHOD, publicKeyBase58: base58Encode(otherBytes), publicKeyJwk: publicJwk }))).toBe(true);
  });

  it('refuses as did_invalid a list signed under a key of small order, whose forged signature meets the equation, and the function it returns resolves false', async () => {
    const identity = new Uint8Array([1, ...new Array<number>(31).fill(0)]);
    const forged = (() => {
      const list = statusList([]);
      const proof = { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022', created: '2026-01-01T00:00:00Z', verificationMethod: METHOD, proofPurpose: 'assertionMethod', '@context': list['@context'] };
      return { ...list, proof: { ...proof, proofValue: `z${base58Encode(new Uint8Array([1, ...new Array<number>(63).fill(0)]))}` } };
    })();
    const smallOrder = { publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(identity).toString('base64url') } };
    expect(await verify(forged, didDocument({ id: METHOD, ...smallOrder }))).toBe(false);
    expect(await checkUnder(smallOrder, forged)).toEqual({ revoked: true, fresh: false, reason: expect.any(String), ...codedAs('did_invalid') });
  });
});

// ── A list served as text, read in time linear in its length ─────────────────

describe('createRevocationChecker reading a list served as text', () => {
  const textFetch = (body: string): SafeFetch => async () => ({ ok: true, status: 200, text: () => Promise.resolve(body), json: () => Promise.resolve(JSON.parse(body)) });
  const entry = { statusListCredential: STATUS_URL, statusListIndex: '5' };
  const ofIssuer = { credentialIssuer: ISSUER };
  const checkServed = (body: string) =>
    createRevocationChecker({ fetch: textFetch(body), now: NOW, verifyStatusList: createStatusListProofVerifier({ didResolver: resolverFor(didDocument()) }) })(entry, ofIssuer);

  it('reads a list with 512 KiB of JSON whitespace on each side', async () => {
    const pad = ' \t\n\r'.repeat(128 * 1024);
    expect(await checkServed(`${pad}${JSON.stringify(signEddsaJcs2022(statusList([5])))}${pad}`)).toEqual({ revoked: true, fresh: true, ...BIT_SET });
  });

  // SPEC-ENTITY-CARD.md Appendix D.6 refuses a list secured as a compact JWT otherwise than a body that cannot be decoded.
  it('refuses a body that is not JSON as configuration_error through a fetch that answers no text(), which could not tell a compact JWT from it', async () => {
    const jsonOnly = (body: string): SafeFetch => async () => ({ ok: true, status: 200, json: () => Promise.resolve().then(() => JSON.parse(body)) });
    const checkJsonOnly = (body: string) =>
      createRevocationChecker({ fetch: jsonOnly(body), now: NOW, verifyStatusList: createStatusListProofVerifier({ didResolver: resolverFor(didDocument()) }) })(entry, ofIssuer);
    const undecided = { revoked: true, fresh: false, reason: expect.stringContaining('give the checker a fetch that answers text()'), ...codedAs('configuration_error') };
    const jwt = 'eyJhbGciOiJFZERTQSJ9.eyJpc3MiOiJkaWQ6d2ViOmEuZXhhbXBsZSJ9.c2ln';
    expect(await checkJsonOnly(jwt)).toEqual(undecided);
    expect(await checkJsonOnly('<html>not found</html>')).toEqual(undecided);
    // With its text, the one is a list secured otherwise than SPEC.md §6.6 reads, the other one that cannot be decoded.
    expect(await checkServed(jwt)).toEqual({ revoked: true, fresh: false, reason: expect.any(String), ...codedAs('status_signer_untrusted') });
    expect(await checkServed('<html>not found</html>')).toEqual({ revoked: true, fresh: false, reason: expect.any(String), ...codedAs('status_unavailable') });
    // A list that is JSON is read through json() as before.
    expect(await checkJsonOnly(JSON.stringify(signEddsaJcs2022(statusList([5]))))).toEqual({ revoked: true, fresh: true, ...BIT_SET });
  });

  // A presenter names the URL of a Card's own list, so its body is counterparty data: a trim that
  // took time quadratic in a run of whitespace blocked the event loop for about 20 s on this body,
  // and for minutes on 1 MiB, which no deadline interrupts.
  it('reads a body whose whitespace sits inside it in time comparable to one of the same length without', async () => {
    vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const length = 192 * 1024;
    const timed = async (body: string): Promise<number> => {
      const start = performance.now();
      expect(await checkServed(body)).toEqual({ revoked: true, fresh: false, reason: expect.any(String), ...codedAs('status_signer_untrusted') });
      return performance.now() - start;
    };
    await timed(`{"a":"${'x'.repeat(length)}"}`); // warm up
    const baseline = await timed(`{"a":"${'x'.repeat(length)}"}`);
    // Generous: the quadratic trim took over a hundred times the baseline here.
    expect(await timed(`{"a":${' '.repeat(length)}1}`)).toBeLessThan(10 * baseline + 250);
  });
});
