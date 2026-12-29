/**
 * CheqdStatusListResolver — the DEF CON demo's 18-case fail-closed matrix,
 * ported onto upstream-native fixtures: a REAL signed status list minted by
 * `StatusList2021Manager` (real Ed25519, real gzip), served through a stub
 * `FetchProvider`, with the issuer's key published MULTIBASE-ONLY in the DID
 * document — the cheqd-realistic shape `verificationMethodJwk` exists for.
 */
import { WebvhVersionsSeen, type WebvhVersionStore } from '../../../delegation/did-webvh-seen.js';
import { UndecidedRefusalError } from '../../../utils/thrown-words.js';
import { describe, it, expect, vi, afterEach, beforeAll, beforeEach } from 'vitest';
import { DEADLINES, REFUSED_TIMEOUTS, settledAt, timeoutTypeError } from '../../../__tests__/utils/deadlines.js';
import {
  CheqdStatusListResolver,
  createCheqdStatusListResolver,
} from '../statuslist-resolver.js';
import {
  createRealCryptoProvider,
  createRealIdentity,
  createRealStatusListManager,
  type RealStatusListSetup,
} from '../../../__tests__/audit/helpers/crypto-helpers.js';
import { statusListGzipCodec } from '../../../utils/statuslist-gzip.js';
import { encodeStatusListPayload } from '../../../utils/statuslist-bits.js';
import { base58Encode } from '../../../utils/base58.js';
import { base64urlEncodeFromBytes } from '../../../utils/base64.js';
import { createEddsaJcs2022SigningFunction } from '../../../delegation/eddsa-jcs-signer.js';
import { canonicalizeJSON } from '../../../delegation/utils.js';
import type { AgentIdentity } from '../../../providers/base.js';
import type { FetchProvider } from '../../../providers/base.js';
import type { DIDResolver } from '../../../delegation/vc-verifier.types.js';
import type { NodeCryptoProvider } from '../../../__tests__/utils/node-crypto-provider.js';
import { issuerDidDocument, methodOf } from '../../../__tests__/utils/did-documents.js';
import type {
  CredentialStatus,
  StatusList2021Credential,
} from '../../../types/protocol.js';

describe('CheqdStatusListResolver (real crypto, stubbed transport)', () => {
  let crypto: NodeCryptoProvider;
  let issuerIdentity: AgentIdentity;
  let setup: RealStatusListSetup;
  let clearEntry: CredentialStatus;
  let revokedEntry: CredentialStatus;
  let listUrl: string;
  let signedList: StatusList2021Credential;
  let didResolver: DIDResolver;

  let fetchLog: Array<{ url: string; headers: Record<string, string> }> = [];
  let serveOverride: (() => unknown) | null = null;
  let serveStatus = 200;

  const fetchProvider = {
    async fetch(url: string, init?: { headers?: Record<string, string> }) {
      fetchLog.push({ url, headers: init?.headers ?? {} });
      const body = serveOverride
        ? serveOverride()
        : await setup.storage.getStatusList(url);
      return new Response(JSON.stringify(body ?? null), {
        status: body == null && serveStatus === 200 ? 404 : serveStatus,
      });
    },
  } as unknown as FetchProvider;

  const makeResolver = (
    overrides?: Partial<ConstructorParameters<typeof CheqdStatusListResolver>[0]>,
  ) =>
    new CheqdStatusListResolver({
      fetchProvider,
      didResolver,
      cryptoProvider: crypto,
      expectedIssuerDid: issuerIdentity.did,
      decompressor: statusListGzipCodec,
      cacheTtlMs: 0, // test isolation; caching cases opt in explicitly
      versionsSeen: new WebvhVersionsSeen(), // test isolation: a store of each resolver's own
      ...overrides,
    });

  beforeAll(async () => {
    crypto = createRealCryptoProvider();
    issuerIdentity = await createRealIdentity(crypto);
    setup = createRealStatusListManager(crypto, issuerIdentity, {
      statusListBaseUrl: 'https://status.example',
    });

    clearEntry = await setup.manager.allocateStatusEntry('revocation');
    revokedEntry = await setup.manager.allocateStatusEntry('revocation');
    await setup.manager.updateStatus(revokedEntry, true);

    listUrl = clearEntry.statusListCredential;
    const stored = await setup.storage.getStatusList(listUrl);
    if (!stored) throw new Error('fixture: status list not stored');
    signedList = stored;

    // Publish the issuer's key MULTIBASE-ONLY (cheqd DID documents publish
    // publicKeyMultibase, not JWKs) under the kid the signing function names.
    didResolver = {
      async resolve(did: string) {
        if (did !== issuerIdentity.did) return null;
        return issuerDidDocument(methodOf(issuerIdentity, { form: 'multibase' }));
      },
    };
  });

  /** The issuer's list with its subject changed by `change`, signed again by the issuer's key. */
  async function resignedList(change: (subject: Record<string, unknown>) => Record<string, unknown>) {
    const { proof, ...unsigned } = signedList as unknown as Record<string, unknown> & { proof: Record<string, unknown> };
    const changed = { ...unsigned, credentialSubject: change(unsigned.credentialSubject as Record<string, unknown>) };
    const signature = await crypto.sign(new TextEncoder().encode(canonicalizeJSON(changed)), issuerIdentity.privateKey);
    return { ...changed, proof: { ...proof, proofValue: base64urlEncodeFromBytes(signature) } };
  }

  async function listWithExpiringProof(
    issuedAt: number,
    expiresAt: number,
    { encodedList = signedList.credentialSubject.encodedList, validUntil }: { encodedList?: string; validUntil?: number } = {},
  ) {
    const { proof: _proof, ...unsigned } = signedList;
    const document = {
      ...unsigned,
      issuanceDate: new Date(issuedAt).toISOString(),
      ...(validUntil === undefined ? {} : { validUntil: new Date(validUntil).toISOString() }),
      credentialSubject: { ...unsigned.credentialSubject, encodedList },
    };
    const sign = createEddsaJcs2022SigningFunction(
      { crypto, privateKey: issuerIdentity.privateKey },
      { expires: new Date(expiresAt).toISOString() },
    );
    return { ...document, proof: await sign(canonicalizeJSON(document), issuerIdentity.did, issuerIdentity.kid) };
  }

  beforeEach(() => {
    fetchLog = [];
    serveOverride = null;
    serveStatus = 200;
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  // ── The deadline of each dependency ───────────────────────────

  /** How `checkStatus` on a clear entry ends: `resolved`, or the message it rejects with. */
  const ending = (resolver: CheqdStatusListResolver) =>
    resolver.checkStatus(clearEntry).then(() => 'resolved', (error: Error) => error.message);

  it.each(DEADLINES)('%s: gives up on a list read that has not answered by the deadline', async (_label, option, ms) => {
    const outcome = await settledAt(ms, (never) => ending(makeResolver({ fetchProvider: { fetch: never } as unknown as FetchProvider, ...option })));
    expect(outcome).toBe('Status list fetch deadline exceeded');
  });

  it.each(DEADLINES)('%s: gives up on an issuer DID its resolver has not resolved by the deadline', async (_label, option, ms) => {
    const outcome = await settledAt(ms, (never) => ending(makeResolver({ didResolver: { resolve: never }, ...option })));
    expect(outcome).toBe('DID resolution deadline exceeded');
  });

  it.each(REFUSED_TIMEOUTS)('throws a TypeError when built with a dependencyTimeoutMs of %s', (_label, value, got) => {
    const dependencyTimeoutMs = value as number;
    expect(() => makeResolver({ dependencyTimeoutMs })).toThrow(timeoutTypeError(got));
    expect(() => createCheqdStatusListResolver({
      fetchProvider, didResolver, cryptoProvider: crypto, expectedIssuerDid: issuerIdentity.did, decompressor: statusListGzipCodec, dependencyTimeoutMs,
    })).toThrow(timeoutTypeError(got));
  });

  // ── Verdicts ──────────────────────────────────────────────────

  it('returns false for a clear index', async () => {
    expect(await makeResolver().checkStatus(clearEntry)).toBe(false);
  });

  it('returns true for a revoked index', async () => {
    expect(await makeResolver().checkStatus(revokedEntry)).toBe(true);
  });

  // ── Versions of one list ──────────────────────────────────────

  describe('an older list after a newer one (utils/statuslist-newest.ts)', () => {
    /** The issuer's list, signed to be issued `minutesAgo` minutes ago, with its revoked entry set, or with no entry set. */
    const issuedAgo = async (minutesAgo: number, revoked: boolean) => {
      const encodedList = revoked
        ? signedList.credentialSubject.encodedList
        : await encodeStatusListPayload(new Uint8Array(16 * 1024), (bytes) => statusListGzipCodec.compress(bytes));
      return listWithExpiringProof(Date.now() - minutesAgo * 60_000, Date.now() + 3_600_000, { encodedList, validUntil: Date.now() + 3_600_000 });
    };

    it('answers from the newer list while its window runs, so the entry it revoked stays revoked', async () => {
      const newer = await issuedAgo(1, true);
      const older = await issuedAgo(2, false);
      const resolver = makeResolver();
      serveOverride = () => newer;
      expect(await resolver.checkStatus(revokedEntry)).toBe(true);
      serveOverride = () => older;
      expect(await resolver.checkStatus(revokedEntry)).toBe(true);
    });

    it('does not answer from a held list whose proof has expired, but asks the store, which refuses the older copy', async () => {
      const store = new WebvhVersionsSeen();
      const expiring = await listWithExpiringProof(Date.now() - 60_000, Date.now() + 700, { encodedList: signedList.credentialSubject.encodedList, validUntil: Date.now() + 3_600_000 });
      const older = await issuedAgo(2, false);
      const resolver = makeResolver({ versionsSeen: store });
      serveOverride = () => expiring;
      expect(await resolver.checkStatus(revokedEntry)).toBe(true);
      await new Promise((resolve) => setTimeout(resolve, 900));
      serveOverride = () => older;
      await expect(resolver.checkStatus(revokedEntry)).rejects.toThrow(/older than one this verifier has seen/);
    });

    it('refuses in time a list whose store never answers, and tells the store to stop', async () => {
      const signals: Array<AbortSignal | undefined> = [];
      const store: WebvhVersionStore = {
        admit: () => undefined,
        lastSeen: () => undefined,
        admitStatusList: (_key, _time, options) => (signals.push(options?.signal), new Promise<string | undefined>(() => undefined)),
      };
      const body = await issuedAgo(1, false);
      serveOverride = () => body;
      const started = Date.now();
      await expect(makeResolver({ versionsSeen: store, dependencyTimeoutMs: 100 }).checkStatus(revokedEntry)).rejects.toThrow(/did not answer in time/);
      expect(Date.now() - started).toBeLessThan(2000);
      expect(signals).toHaveLength(1);
      expect(signals[0]?.aborted).toBe(true);
    });

    it('reads a set bit from a list whose store fails, and nothing else: another entry of that list is still refused', async () => {
      const store: WebvhVersionStore = {
        admit: () => undefined,
        lastSeen: () => undefined,
        admitStatusList: async () => Promise.reject(new Error('the store is down')),
      };
      const body = await issuedAgo(1, true);
      serveOverride = () => body;
      const resolver = makeResolver({ versionsSeen: store, cacheTtlMs: 60_000 });
      expect(await resolver.checkStatus(revokedEntry)).toBe(true);
      await expect(resolver.checkStatus(clearEntry)).rejects.toThrow(/has seen failed/);
    });

    it('refuses a list that has ended as one that says nothing of now, so the refusal is unchecked', async () => {
      const encodedList = signedList.credentialSubject.encodedList;
      const ended = await listWithExpiringProof(Date.now() - 900_000, Date.now() + 3_600_000, { encodedList, validUntil: Date.now() - 600_000 });
      serveOverride = () => ended;
      await expect(makeResolver().checkStatus(clearEntry)).rejects.toBeInstanceOf(UndecidedRefusalError);
    });

    it('refuses the older list when the store has seen the newer one and this resolver holds nothing of it, as after a restart', async () => {
      const store = new WebvhVersionsSeen();
      const bodyOfNewer = await issuedAgo(1, true);
      serveOverride = () => bodyOfNewer;
      expect(await makeResolver({ versionsSeen: store }).checkStatus(revokedEntry)).toBe(true);
      const bodyOfOlder = await issuedAgo(2, false);
      serveOverride = () => bodyOfOlder;
      await expect(makeResolver({ versionsSeen: store }).checkStatus(revokedEntry)).rejects.toThrow(/older than one this verifier has seen/);
      // A store of another process that has seen nothing takes it, which is what the README says of one in memory.
      expect(await makeResolver({ versionsSeen: new WebvhVersionsSeen() }).checkStatus(revokedEntry)).toBe(false);
    });
  });

  it.each([['"false"', 'false'], ['1', 1], ['{}', {}], ['undefined', undefined], ['false', false]])(
    'refuses the list when the crypto provider answers %s for its signature',
    async (_label, answer) => {
      const cryptoProvider = { verify: async () => answer } as unknown as typeof crypto;
      await expect(makeResolver({ cryptoProvider }).checkStatus(clearEntry)).rejects.toThrow(
        'Status list signature verification FAILED against the issuer DID document',
      );
    },
  );

  it('reads the list when the crypto provider answers the literal true', async () => {
    const cryptoProvider = { verify: async () => true } as unknown as typeof crypto;
    expect(await makeResolver({ cryptoProvider }).checkStatus(clearEntry)).toBe(false);
  });

  it('factory returns a working instance', () => {
    expect(
      createCheqdStatusListResolver({
        fetchProvider,
        didResolver,
        cryptoProvider: crypto,
        expectedIssuerDid: issuerIdentity.did,
        decompressor: statusListGzipCodec,
      }),
    ).toBeInstanceOf(CheqdStatusListResolver);
  });

  // ── Fail-closed matrix ────────────────────────────────────────

  it('rejects a non-https statusListCredential URL', async () => {
    await expect(
      makeResolver().checkStatus({ ...clearEntry, statusListCredential: 'http://x' }),
    ).rejects.toThrow(/https URL/);
  });

  it.each(['0x2A', ' 42', '+42', '1e1', '4.2', 'abc', ''])(
    'rejects non-canonical statusListIndex %j',
    async (bad) => {
      await expect(
        makeResolver().checkStatus({ ...clearEntry, statusListIndex: bad }),
      ).rejects.toThrow(/must be a non-negative decimal string/);
    },
  );

  it('rejects an index beyond the safe integer range', async () => {
    await expect(
      makeResolver().checkStatus({ ...clearEntry, statusListIndex: '9007199254740992' }),
    ).rejects.toThrow(/safe integer range/);
  });

  it('fail-closes on an out-of-range index (beyond the bitstring)', async () => {
    await expect(
      makeResolver().checkStatus({ ...clearEntry, statusListIndex: '99999999' }),
    ).rejects.toThrow(/out of range/);
  });

  it('fail-closes on an HTTP error', async () => {
    serveStatus = 500;
    await expect(makeResolver().checkStatus(clearEntry)).rejects.toThrow(/HTTP 500/);
  });

  it('quotes a list URL it cannot fetch, and one no list could answer, as a refusal quotes any value', async () => {
    const long = `https://status.example/${'l'.repeat(100_000)}`;
    await expect(makeResolver().checkStatus({ ...clearEntry, statusListCredential: long }))
      .rejects.toMatchObject({ message: `Status list fetch failed: HTTP 404 for "${long.slice(0, 64)}"...` });
    // A lone surrogate is no character of a URI (RFC 3986 §2), so the entry is malformed before any fetch (SPEC.md §6.6).
    await expect(makeResolver().checkStatus({ ...clearEntry, statusListCredential: 'https://status.example/\uD800' }))
      .rejects.toMatchObject({
        code: 'delegation_malformed',
        message: 'the entry\'s statusListCredential ("https://status.example/\\ud800") is not an absolute URL',
      });
  });

  it('refuses an entry no list could answer as malformed, before it holds the URL to https or fetches anything (SPEC.md §6.6)', async () => {
    const unanswerable: [Record<string, unknown>, string][] = [
      [{ statusListCredential: 'status/1' }, 'the entry\'s statusListCredential ("status/1") is not an absolute URL'],
      [{ statusListCredential: ` ${listUrl}` }, `the entry's statusListCredential (" ${listUrl}") is not an absolute URL`],
      [{ statusListCredential: 'http://status.example/a b' }, 'the entry\'s statusListCredential ("http://status.example/a b") is not an absolute URL'],
      [{ id: listUrl }, `the entry's id is the URL of its list ("${listUrl}")`],
    ];
    for (const [change, message] of unanswerable) {
      await expect(makeResolver().checkStatus({ ...clearEntry, ...change } as CredentialStatus))
        .rejects.toMatchObject({ code: 'delegation_malformed', message });
    }
    expect(fetchLog).toEqual([]);
  });

  it('fail-closes when the resource is not a StatusList2021Credential', async () => {
    serveOverride = () => ({ ...signedList, type: ['VerifiableCredential'] });
    await expect(makeResolver().checkStatus(clearEntry)).rejects.toThrow(
      /not a StatusList2021Credential/,
    );
  });

  it('fail-closes on a malformed credentialSubject', async () => {
    serveOverride = () => ({
      ...signedList,
      credentialSubject: { ...signedList.credentialSubject, encodedList: '' },
    });
    await expect(makeResolver().checkStatus(clearEntry)).rejects.toThrow(/malformed/);
  });

  it('fail-closes on an UNSIGNED list', async () => {
    serveOverride = () => {
      const { proof: _proof, ...unsigned } = signedList as unknown as Record<string, unknown>;
      return unsigned;
    };
    await expect(makeResolver().checkStatus(clearEntry)).rejects.toThrow(/unsigned/);
  });

  it('fail-closes when the issuer is not the pinned issuer', async () => {
    await expect(
      makeResolver({ expectedIssuerDid: 'did:cheqd:testnet:attacker' })
        .checkStatus(clearEntry),
    ).rejects.toThrow(/does not keep this list.s URL: "did:cheqd:testnet:attacker" does, as the issuer this resolver is configured with$/);
  });

  it('names an issuer other than the pinned one as a refusal names any value, never converting it, and quotes the pinned one', async () => {
    const long = `did:cheqd:testnet:${'x'.repeat(100)}`;
    const notPinned = (named: string) =>
      `status list issuer ${named} does not keep this list's URL: "${issuerIdentity.did}" does, as the issuer this resolver is configured with`;
    // An issuer read as a credential's is (a string, or an object's string id) is quoted; anything
    // else names no issuer, and is never converted to find one.
    const refusals: [unknown, string][] = [
      ['did:cheqd:testnet:attacker', notPinned('"did:cheqd:testnet:attacker"')],
      [long, notPinned(`"${long.slice(0, 64)}"...`)],
      [{ id: 5 }, 'status list names no issuer'],
      [{ id: JSON.parse('{"toString":"x"}') }, 'status list names no issuer'],
      [[issuerIdentity.did], 'status list names no issuer'],
    ];
    for (const [issuer, reason] of refusals) {
      serveOverride = () => ({ ...signedList, issuer });
      await expect(makeResolver().checkStatus(clearEntry)).rejects.toThrow(new Error(reason));
    }
  });

  it('fail-closes on a statusPurpose mismatch', async () => {
    await expect(
      makeResolver().checkStatus({ ...clearEntry, statusPurpose: 'suspension' }),
    ).rejects.toThrow(/statusPurpose mismatch/);
  });

  it("quotes the list's purpose and the credential's as a refusal quotes any value, bounded and escaped", async () => {
    // 'x' and a lone surrogate, 1,000 times: the cut keeps 64 characters and escapes each surrogate.
    const statusPurpose = 'x\uD800'.repeat(1000) as CredentialStatus['statusPurpose'];
    const quoted = `"${'x\\ud800'.repeat(32)}"...`;
    await expect(makeResolver().checkStatus({ ...clearEntry, statusPurpose })).rejects.toThrow(
      new Error(`status list statusPurpose mismatch: the list's is "revocation" and the entry's is ${quoted}`),
    );
    const unstated = await resignedList(({ statusPurpose: _purpose, ...subject }) => subject);
    serveOverride = () => unstated;
    await expect(makeResolver().checkStatus({ ...clearEntry, statusPurpose })).rejects.toThrow(
      new Error(`status list has no statusPurpose (the entry's is ${quoted})`),
    );
    const long = await resignedList((subject) => ({ ...subject, statusPurpose: `revocation\n${'y'.repeat(100)}` }));
    serveOverride = () => long;
    await expect(makeResolver().checkStatus(clearEntry)).rejects.toThrow(
      new Error(`status list statusPurpose mismatch: the list's is "revocation\\n${'y'.repeat(53)}"... and the entry's is "revocation"`),
    );
    const restated = await resignedList((subject) => subject);
    serveOverride = () => restated;
    expect(await makeResolver().checkStatus(clearEntry)).toBe(false);
  });

  it('fail-closes when the proof is missing proofValue', async () => {
    serveOverride = () => ({ ...signedList, proof: { type: 'Ed25519Signature2020' } });
    await expect(makeResolver().checkStatus(clearEntry)).rejects.toThrow(
      /missing proofValue/,
    );
  });

  it('fail-closes when the issuer DID cannot be resolved', async () => {
    const noDoc: DIDResolver = { resolve: async () => null };
    await expect(
      makeResolver({ didResolver: noDoc }).checkStatus(clearEntry),
    ).rejects.toThrow(/Could not resolve issuer DID/);
  });

  it('fail-closes when no verification method matches the proof kid', async () => {
    const wrongKid: DIDResolver = {
      resolve: async () => ({
        id: issuerIdentity.did,
        verificationMethod: [
          {
            id: `${issuerIdentity.did}#other-key`,
            type: 'Ed25519VerificationKey2020',
            controller: issuerIdentity.did,
            publicKeyBase58: base58Encode(new Uint8Array(32)),
          },
        ],
      }),
    };
    await expect(
      makeResolver({ didResolver: wrongKid }).checkStatus(clearEntry),
    ).rejects.toThrow(/not found under assertionMethod of/);
  });

  it('fail-closes on a TAMPERED list (signature no longer covers the bytes)', async () => {
    serveOverride = () => ({
      ...signedList,
      credentialSubject: {
        ...signedList.credentialSubject,
        id: 'https://status.example/elsewhere#list', // any post-signing mutation
      },
    });
    await expect(makeResolver().checkStatus(clearEntry)).rejects.toThrow(
      /signature verification FAILED/,
    );
  });

  // ── Caching + transport discipline ────────────────────────────

  it('serves from the verified-document cache within TTL, with clean URLs', async () => {
    const cachingResolver = makeResolver({ cacheTtlMs: 60_000 });
    await cachingResolver.checkStatus(clearEntry);
    await cachingResolver.checkStatus(revokedEntry);
    expect(fetchLog.length).toBe(1); // one list, two credentials, one fetch
    expect(fetchLog[0]!.url).toBe(listUrl);
    expect(fetchLog[0]!.url).not.toContain('?'); // cheqd 400s on query params
    expect(fetchLog[0]!.headers['Accept']).toBe('application/json');
    expect(fetchLog[0]!.headers['Cache-Control']).toBeUndefined();
  });

  it('invalidateCache() refetches with upstream cache-busting headers', async () => {
    const cachingResolver = makeResolver({ cacheTtlMs: 60_000 });
    await cachingResolver.checkStatus(clearEntry);
    cachingResolver.invalidateCache();
    await cachingResolver.checkStatus(clearEntry);
    expect(fetchLog.length).toBe(2);
    expect(fetchLog[1]!.headers['Cache-Control']).toBe('no-cache');
    expect(fetchLog[1]!.headers['Pragma']).toBe('no-cache');
  });

  it('busts upstream caches on the one fetch after invalidateCache(), and not after', async () => {
    const uncached = makeResolver();
    uncached.invalidateCache();
    await uncached.checkStatus(clearEntry);
    await uncached.checkStatus(clearEntry);
    expect(fetchLog.map((entry) => entry.headers['Cache-Control'])).toEqual(['no-cache', undefined]);
  });

  it('a cached list expires cacheTtlMs after its fetch, however often it is read', async () => {
    const fetchedAt = Date.now();
    vi.useFakeTimers({ toFake: ['Date'], now: fetchedAt });
    try {
      const cachingResolver = makeResolver({ cacheTtlMs: 1_000 });
      await cachingResolver.checkStatus(clearEntry);
      vi.setSystemTime(fetchedAt + 600);
      await cachingResolver.checkStatus(clearEntry);
      vi.setSystemTime(fetchedAt + 1_200);
      await cachingResolver.checkStatus(clearEntry);
      expect(fetchLog.length).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it('cacheTtlMs: 0 disables document caching (every call fetches)', async () => {
    const uncached = makeResolver();
    await uncached.checkStatus(clearEntry);
    await uncached.checkStatus(clearEntry);
    expect(fetchLog.length).toBe(2);
  });

  it('refetches at signed proof expiry, refuses a stale response and reads a newly signed revocation', async () => {
    const startedAt = Date.parse('2030-01-01T00:00:00Z');
    vi.useFakeTimers({ toFake: ['Date'], now: startedAt });
    const resolver = makeResolver({ cacheTtlMs: 60_000 });
    const allClear = await encodeStatusListPayload(new Uint8Array(16_384), statusListGzipCodec.compress);
    let published = await listWithExpiringProof(startedAt, startedAt + 1_000, { encodedList: allClear });
    serveOverride = () => published;
    expect(await resolver.checkStatus(revokedEntry)).toBe(false);

    vi.setSystemTime(startedAt + 1_000);
    expect(await resolver.checkStatus(revokedEntry)).toBe(false);
    expect(fetchLog).toHaveLength(1);

    vi.setSystemTime(startedAt + 1_001);
    await expect(resolver.checkStatus(revokedEntry)).rejects.toMatchObject({ code: 'status_signer_untrusted' });
    expect(fetchLog).toHaveLength(2);

    published = await listWithExpiringProof(startedAt, startedAt + 60_000);
    expect(await resolver.checkStatus(revokedEntry)).toBe(true);
    expect(await resolver.checkStatus(revokedEntry)).toBe(true);
    expect(fetchLog).toHaveLength(3);
  });

  it('refuses a proof that expires during issuer DID resolution', async () => {
    const startedAt = Date.parse('2030-01-01T00:00:00Z');
    vi.useFakeTimers({ toFake: ['Date'], now: startedAt });
    const published = await listWithExpiringProof(startedAt, startedAt + 1_000);
    serveOverride = () => published;
    const resolver = makeResolver({
      didResolver: {
        resolve: async (did) => {
          vi.setSystemTime(startedAt + 1_001);
          return didResolver.resolve(did);
        },
      },
    });
    await expect(resolver.checkStatus(clearEntry)).rejects.toMatchObject({ code: 'status_signer_untrusted' });
  });

  it.each([
    ['proof', 'status_signer_untrusted'],
    ['credential', 'status_unavailable'],
  ])('refuses a cached bit when the %s expires during decompression', async (bound, code) => {
    const start = Date.parse('2030-01-01T00:00:00Z');
    vi.useFakeTimers({ toFake: ['Date'], now: start });
    const list = await listWithExpiringProof(start, start + (bound === 'proof' ? 1_000 : 60_000), {
      validUntil: start + (bound === 'credential' ? 1_000 : 60_000),
    });
    serveOverride = () => list;
    const decompress = vi.fn(statusListGzipCodec.decompress);
    const resolver = makeResolver({ cacheTtlMs: 60_000, maxClockSkewMs: 0, decompressor: { decompress } });
    expect(await resolver.checkStatus(clearEntry)).toBe(false);

    decompress.mockImplementationOnce(async (bytes, limits) => {
      vi.setSystemTime(start + 1_001);
      return statusListGzipCodec.decompress(bytes, limits);
    });
    await expect(resolver.checkStatus(clearEntry)).rejects.toMatchObject({ code });
    expect(fetchLog).toHaveLength(1);
  });

  it('verifies a StatusList2021Credential signed with DataIntegrityProof / eddsa-jcs-2022 alongside legacy lists', async () => {
    const { proof: _legacyProof, ...unsigned } = signedList as unknown as Record<string, unknown>;
    const signEddsaJcs = createEddsaJcs2022SigningFunction(
      { crypto, privateKey: issuerIdentity.privateKey },
      { created: '2026-12-10T18:00:00Z' },
    );
    const eddsaProof = await signEddsaJcs(canonicalizeJSON(unsigned), issuerIdentity.did, issuerIdentity.kid);
    const eddsaList = { ...unsigned, proof: eddsaProof };

    expect(await makeResolver().checkStatus(clearEntry)).toBe(false);
    expect(await makeResolver().checkStatus(revokedEntry)).toBe(true);

    serveOverride = () => eddsaList;
    expect(await makeResolver().checkStatus(clearEntry)).toBe(false);
    expect(await makeResolver().checkStatus(revokedEntry)).toBe(true);

    serveOverride = () => ({
      ...eddsaList,
      proof: { ...eddsaProof, created: '2026-12-10T18:00:01Z' },
    });
    await expect(makeResolver().checkStatus(clearEntry)).rejects.toThrow(/signature verification FAILED/);
  });

  it('fail-closes before DID resolution on unsupported cryptosuite or missing proofPurpose in eddsa-jcs-2022 status lists', async () => {
    const { proof: _legacyProof, ...unsigned } = signedList as unknown as Record<string, unknown>;
    const signEddsaJcs = createEddsaJcs2022SigningFunction({ crypto, privateKey: issuerIdentity.privateKey });
    const eddsaProof = await signEddsaJcs(canonicalizeJSON(unsigned), issuerIdentity.did, issuerIdentity.kid);
    const resolveSpy = vi.fn(didResolver.resolve);
    const spiedResolver: DIDResolver = { resolve: resolveSpy };

    serveOverride = () => ({ ...unsigned, proof: { ...eddsaProof, cryptosuite: 'eddsa-rdfc-2022' } });
    await expect(makeResolver({ didResolver: spiedResolver }).checkStatus(clearEntry)).rejects.toThrow(
      /Unsupported credential proof\.cryptosuite/,
    );

    serveOverride = () => ({ ...unsigned, proof: { ...eddsaProof, proofPurpose: undefined } });
    await expect(makeResolver({ didResolver: spiedResolver }).checkStatus(clearEntry)).rejects.toThrow(
      /Proof purpose is absent/,
    );

    serveOverride = () => ({ ...signedList, proof: { ...signedList.proof, cryptosuite: 'eddsa-jcs-2022' } });
    await expect(makeResolver({ didResolver: spiedResolver }).checkStatus(clearEntry)).rejects.toThrow(
      /must not state cryptosuite/,
    );

    expect(resolveSpy).not.toHaveBeenCalled();
  });
});
