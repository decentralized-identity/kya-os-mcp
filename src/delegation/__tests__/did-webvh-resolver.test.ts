import { beforeAll, describe, expect, it, vi } from 'vitest';
import type { DIDLogEntry } from 'didwebvh-ts';
import type { FetchProvider } from '../../providers/base.js';
import {
  createDidWebvhResolver,
  DidWebvhResolver,
  didWebvhLocationUrl,
  isDidWebvh,
  parseDidWebvh,
  type DidWebvhResolverOptions,
} from '../did-webvh-resolver.js';
import { WebvhVersionsSeen, type WebvhVersionStore } from '../did-webvh-seen.js';
import { resolveWebvhLog } from '../did-webvh-log.js';
import type { DIDDocument } from '../vc-verifier.types.js';
import {
  createWebvhLog,
  deactivateWebvhLog,
  resealed,
  signedAgain,
  updateWebvhLog,
  webvhKey,
  webvhLogText,
  webvhLogUrl,
  webvhWitnessFile,
  webvhWitnessUrl,
  type WebvhLog,
} from './helpers/webvh-logs.js';

const updateKey = webvhKey('update-1');
const otherKey = webvhKey('update-2');
const nextKey = webvhKey('update-3');
const firstDocumentKey = webvhKey('document-1');
const secondDocumentKey = webvhKey('document-2');
const witnessKey = webvhKey('witness-1');

const JANUARY = '2026-01-01T00:00:00Z';
const FEBRUARY = '2026-02-01T00:00:00Z';
const MARCH = '2026-03-01T00:00:00Z';

/** A provider serving `files`, URL to body, and 404 for any other URL, counting each request. */
function serving(files: Record<string, string>): FetchProvider & { requests: string[] } {
  const requests: string[] = [];
  return {
    requests,
    resolveDID: vi.fn(),
    fetchStatusList: vi.fn(),
    fetchDelegationChain: vi.fn(),
    fetch: vi.fn(async (url: string) => {
      requests.push(url);
      const body = files[url];
      return body === undefined ? new Response('not found', { status: 404 }) : new Response(body, { status: 200 });
    }),
  } as unknown as FetchProvider & { requests: string[] };
}

/** The log of `fixture`, served where its DID names it. */
function logOf(fixture: { did: string; log: readonly DIDLogEntry[] }): Record<string, string> {
  return { [webvhLogUrl(fixture.did)]: webvhLogText(fixture.log) };
}

/** The `publicKeyMultibase` of each verification method of `document`. */
function keysOf(document: DIDDocument | null): string[] {
  return (document?.verificationMethod ?? []).map((method) => String((method as unknown as Record<string, unknown>).publicKeyMultibase));
}

/** A store of the versions seen of this test's own, so that no test sees a log another test resolved. */
const fresh = () => ({ versionsSeen: new WebvhVersionsSeen() });

/**
 * Resolve `did` once against `files`, at `signedAt` where it is given, with a fresh resolver that
 * has seen no log, and report the document and the failure.
 */
async function resolveOnce(did: string, files: Record<string, string>, { signedAt, ...options }: DidWebvhResolverOptions & { signedAt?: Date } = {}) {
  const resolver = new DidWebvhResolver(serving(files), { ...fresh(), ...options });
  const document = await resolver.resolve(did, signedAt === undefined ? undefined : { signedAt });
  return { document, failure: resolver.lastFailure(did) };
}

let rotated: WebvhLog;
let bare: WebvhLog;

beforeAll(async () => {
  const created = await createWebvhLog({
    location: { host: 'agent.example.com', paths: ['agents', 'pay-1'] },
    updateKey,
    documentKey: firstDocumentKey,
    created: JANUARY,
    extra: { service: [{ id: '#kya-os-card', type: 'KyaOsEntityCard', serviceEndpoint: 'https://agent.example.com/agents/pay-1/card.json' }] },
  });
  rotated = await updateWebvhLog(created, { signer: updateKey, updated: FEBRUARY, documentKey: secondDocumentKey });
  bare = await createWebvhLog({ location: { host: 'org.example.com' }, updateKey, documentKey: firstDocumentKey, created: JANUARY });
});

describe('did:webvh syntax', () => {
  it('reads the SCID and the location of a did:webvh DID', () => {
    expect(isDidWebvh(rotated.did)).toBe(true);
    expect(isDidWebvh('did:web:agent.example.com')).toBe(false);
    const parsed = parseDidWebvh(rotated.did);
    expect(parsed).toEqual({ scid: rotated.did.split(':')[2], domain: 'agent.example.com', path: ['agents', 'pay-1'] });
    expect(didWebvhLocationUrl(rotated.did)).toBe('https://agent.example.com/agents/pay-1');
    expect(didWebvhLocationUrl(bare.did)).toBe('https://org.example.com');
    expect(didWebvhLocationUrl('did:webvh:QmScid:host.example%3A8443:a')).toBe('https://host.example:8443/a');
  });

  it('names no location for a DID without a SCID, a host, or with a host the did:web rules refuse', () => {
    expect(parseDidWebvh('did:webvh:host.example')).toBeNull();
    expect(parseDidWebvh('did:webvh::host.example')).toBeNull();
    expect(parseDidWebvh('did:webvh:Qm0OIl:host.example')).toBeNull();
    expect(parseDidWebvh('did:webvh:QmScid:host.example%2Fevil')).toBeNull();
    expect(parseDidWebvh('did:web:host.example')).toBeNull();
    expect(didWebvhLocationUrl('did:webvh:QmScid')).toBeNull();
  });
});

describe('DidWebvhResolver', () => {
  it('reads the log at its location and resolves the document of its last entry', async () => {
    const provider = serving(logOf(rotated));
    const resolver = createDidWebvhResolver(provider, fresh());
    const document = await resolver.resolve(rotated.did);
    expect(document?.id).toBe(rotated.did);
    expect(keysOf(document)).toEqual([secondDocumentKey.multikey]);
    expect(provider.requests).toEqual(['https://agent.example.com/agents/pay-1/did.jsonl']);
    expect(Object.isFrozen(document)).toBe(true);
  });

  it('reads a bare host log under /.well-known', async () => {
    const provider = serving(logOf(bare));
    const document = await new DidWebvhResolver(provider, fresh()).resolve(bare.did);
    expect(document?.id).toBe(bare.did);
    expect(provider.requests).toEqual(['https://org.example.com/.well-known/did.jsonl']);
  });

  it('caches a resolved document for cacheTtl, as a did:web document is', async () => {
    const provider = serving(logOf(rotated));
    const resolver = new DidWebvhResolver(provider, { cacheTtl: 60_000, ...fresh() });
    await resolver.resolve(rotated.did);
    await resolver.resolve(rotated.did);
    expect(provider.requests).toHaveLength(1);
  });

  it('resolves no DID of another method, and records nothing for it', async () => {
    const resolver = new DidWebvhResolver(serving({}));
    expect(await resolver.resolve('did:web:agent.example.com')).toBeNull();
    expect(resolver.lastFailure('did:web:agent.example.com')).toBeUndefined();
    expect(await resolver.resolve('did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK')).toBeNull();
  });

  it('refuses a malformed did:webvh DID before any read', async () => {
    const provider = serving({});
    const resolver = new DidWebvhResolver(provider);
    expect(await resolver.resolve('did:webvh:QmScid:host.example#key-1')).toBeNull();
    expect(resolver.lastFailure('did:webvh:QmScid:host.example#key-1')?.detail).toMatch(/is a DID URL/);
    expect(await resolver.resolve('did:webvh:host.example')).toBeNull();
    expect(resolver.lastFailure('did:webvh:host.example')?.detail).toMatch(/SCID, host and path make a URL/);
    expect(provider.requests).toEqual([]);
  });

  it('refuses a DID whose log is not served, and never reads the did:web document of its location in its place', async () => {
    const didWeb = 'did:web:agent.example.com:agents:pay-1';
    const files = { 'https://agent.example.com/agents/pay-1/did.json': JSON.stringify({ id: didWeb }) };
    const { document, failure } = await resolveOnce(rotated.did, files);
    expect(document).toBeNull();
    expect(failure?.cause).toBe('unavailable');
  });

  describe('a log that fails a check refuses the DID', () => {
    it('refuses a log whose first entry does not hash to the SCID', async () => {
      const changed = structuredClone(rotated.log);
      (changed[0]!.state as unknown as Record<string, unknown>).alsoKnownAs = ['https://elsewhere.example'];
      const log = await resealed(changed, 0, [updateKey]);
      const { document, failure } = await resolveOnce(rotated.did, logOf({ did: rotated.did, log }));
      expect(document).toBeNull();
      expect(failure).toMatchObject({ cause: 'invalid_document' });
      expect(failure?.detail).toMatch(/does not hash to the SCID the DID names/);
    });

    it('refuses a log whose entry does not hash to its versionId from the entry before it', async () => {
      const changed = structuredClone(rotated.log);
      changed[1] = await signedAgain({ ...changed[1]!, versionTime: '2026-02-02T00:00:00Z' }, updateKey);
      const { document, failure } = await resolveOnce(rotated.did, logOf({ did: rotated.did, log: changed }));
      expect(document).toBeNull();
      expect(failure?.detail).toMatch(/does not hash to its versionId/);
    });

    it("refuses a log whose entry's proof does not verify", async () => {
      const changed = structuredClone(rotated.log);
      changed[1]!.proof![0]!.proofValue = changed[0]!.proof![0]!.proofValue;
      const { document, failure } = await resolveOnce(rotated.did, logOf({ did: rotated.did, log: changed }));
      expect(document).toBeNull();
      expect(failure?.detail).toMatch(/proof does not verify/);
    });

    it('refuses a log whose entry is signed by a key that is not an update key in force', async () => {
      const changed = structuredClone(rotated.log);
      changed[1] = await signedAgain(changed[1]!, otherKey);
      const { document, failure } = await resolveOnce(rotated.did, logOf({ did: rotated.did, log: changed }));
      expect(document).toBeNull();
      expect(failure?.detail).toMatch(/not an update key in force/);
    });

    it('refuses an entry signed by an update key the entry before it rotated out', async () => {
      const handedOver = await updateWebvhLog(rotated, { signer: updateKey, updated: MARCH, updateKeys: [otherKey] });
      const after = await updateWebvhLog(handedOver, { signer: otherKey, updated: '2026-04-01T00:00:00Z' });
      const changed = structuredClone(after.log);
      changed[3] = await signedAgain(changed[3]!, updateKey);
      expect((await resolveOnce(rotated.did, logOf(after))).document?.id).toBe(rotated.did);
      const { document, failure } = await resolveOnce(rotated.did, logOf({ did: rotated.did, log: changed }));
      expect(document).toBeNull();
      expect(failure?.detail).toMatch(/not an update key in force/);
    });

    it('refuses an entry whose update keys the entry before it did not commit to', async () => {
      const committed = await createWebvhLog({
        location: { host: 'committed.example.com' },
        updateKey,
        documentKey: firstDocumentKey,
        created: JANUARY,
        nextKeys: [otherKey],
      });
      const honoured = await updateWebvhLog(committed, { signer: otherKey, updated: FEBRUARY, updateKeys: [otherKey], nextKeys: [nextKey] });
      expect((await resolveOnce(committed.did, logOf(honoured))).document?.id).toBe(committed.did);
      const broken = structuredClone(honoured.log);
      // Signed by the key it names, so only the commitment is broken.
      broken[1]!.parameters.updateKeys = [witnessKey.multikey];
      const log = await resealed(broken, 1, [witnessKey]);
      const { document, failure } = await resolveOnce(committed.did, logOf({ did: committed.did, log }));
      expect(document).toBeNull();
      expect(failure?.detail).toMatch(/names update keys the entry before it did not commit to/);
    });

    it('refuses a DID that names another SCID than the log it is served', async () => {
      const otherScid = `did:webvh:${bare.did.split(':')[2]}:agent.example.com:agents:pay-1`;
      const { document, failure } = await resolveOnce(otherScid, logOf({ did: otherScid, log: rotated.log }));
      expect(document).toBeNull();
      expect(failure?.detail).toMatch(/the SCID the DID names is not its log's SCID/);
    });

    it('refuses a log whose line is deeper than a DID document may be', async () => {
      const deep = '['.repeat(100) + ']'.repeat(100);
      const { document, failure } = await resolveOnce(rotated.did, { [webvhLogUrl(rotated.did)]: `${webvhLogText(rotated.log)}${deep}\n` });
      expect(document).toBeNull();
      expect(failure?.detail).toMatch(/nesting limit/);
    });
  });

  describe('a signing time resolves the entry in force when the evidence was signed', () => {
    it('resolves a live request against the last entry of the log, so a rotated-out key is not listed', async () => {
      const { document } = await resolveOnce(rotated.did, logOf(rotated));
      expect(keysOf(document)).toEqual([secondDocumentKey.multikey]);
    });

    it('resolves evidence signed before the rotation against the entry then in force', async () => {
      const { document } = await resolveOnce(rotated.did, logOf(rotated), { signedAt: new Date('2026-01-15T00:00:00Z') });
      expect(keysOf(document)).toEqual([firstDocumentKey.multikey]);
    });

    it('resolves evidence signed after the rotation against the entry that rotated the key out', async () => {
      const { document } = await resolveOnce(rotated.did, logOf(rotated), { signedAt: new Date('2026-02-15T00:00:00Z') });
      expect(keysOf(document)).toEqual([secondDocumentKey.multikey]);
    });

    it('refuses evidence signed before the DID existed', async () => {
      const { document, failure } = await resolveOnce(rotated.did, logOf(rotated), { signedAt: new Date('2025-12-01T00:00:00Z') });
      expect(document).toBeNull();
      expect(failure?.detail).toMatch(/no entry of its log was in force/);
    });

    it('still refuses the DID at any signing time when a later entry fails a check', async () => {
      const changed = structuredClone(rotated.log);
      changed[1]!.proof![0]!.proofValue = changed[0]!.proof![0]!.proofValue;
      const { document } = await resolveOnce(rotated.did, logOf({ did: rotated.did, log: changed }), {
        signedAt: new Date('2026-01-15T00:00:00Z'),
      });
      expect(document).toBeNull();
    });
  });

  describe('deactivation', () => {
    it('refuses a deactivated DID for a live request', async () => {
      const deactivated = await deactivateWebvhLog(rotated, updateKey, MARCH);
      const { document, failure } = await resolveOnce(rotated.did, logOf(deactivated));
      expect(document).toBeNull();
      expect(failure?.detail).toMatch(/it is deactivated/);
    });

    it('resolves evidence signed before the deactivation, and refuses evidence signed after it', async () => {
      const deactivated = await deactivateWebvhLog(rotated, updateKey, MARCH);
      const before = await resolveOnce(rotated.did, logOf(deactivated), { signedAt: new Date('2026-02-15T00:00:00Z') });
      expect(keysOf(before.document)).toEqual([secondDocumentKey.multikey]);
      const after = await resolveOnce(rotated.did, logOf(deactivated), { signedAt: new Date('2026-03-15T00:00:00Z') });
      expect(after.document).toBeNull();
      expect(after.failure?.detail).toMatch(/deactivated when the evidence was signed/);
    });
  });

  describe('witnesses', () => {
    let witnessed: WebvhLog;
    beforeAll(async () => {
      witnessed = await createWebvhLog({
        location: { host: 'witnessed.example.com' },
        updateKey,
        documentKey: firstDocumentKey,
        created: JANUARY,
        witnesses: { keys: [witnessKey], threshold: 1 },
      });
    });

    it('resolves a log whose entries carry the approvals its threshold requires', async () => {
      const files = { ...logOf(witnessed), [webvhWitnessUrl(witnessed.did)]: JSON.stringify(await webvhWitnessFile(witnessed.log, [witnessKey])) };
      const provider = serving(files);
      const document = await new DidWebvhResolver(provider, { requireWitnesses: true, ...fresh() }).resolve(witnessed.did);
      expect(document?.id).toBe(witnessed.did);
      expect(provider.requests).toEqual([webvhLogUrl(witnessed.did), webvhWitnessUrl(witnessed.did)]);
    });

    it('refuses a log that names witnesses whose approvals are missing, whatever the policy', async () => {
      const files = { ...logOf(witnessed), [webvhWitnessUrl(witnessed.did)]: '[]' };
      const { document, failure } = await resolveOnce(witnessed.did, files);
      expect(document).toBeNull();
      expect(failure?.detail).toMatch(/witness approvals/);
    });

    it('refuses a log whose witness file is not served', async () => {
      const { document, failure } = await resolveOnce(witnessed.did, logOf(witnessed));
      expect(document).toBeNull();
      expect(failure?.cause).toBe('unavailable');
    });

    it('takes a DID with no witnesses by default, and refuses it when the verifier requires them', async () => {
      expect((await resolveOnce(bare.did, logOf(bare))).document?.id).toBe(bare.did);
      const { document, failure } = await resolveOnce(bare.did, logOf(bare), { requireWitnesses: true });
      expect(document).toBeNull();
      expect(failure?.detail).toMatch(/names no witnesses/);
    });
  });

  describe('never serves an older version than one already seen', () => {
    it('refuses a log that ends before the last version the resolver has seen', async () => {
      const files = logOf(rotated);
      const resolver = new DidWebvhResolver(serving(files), { cacheTtl: 0, ...fresh() });
      expect(await resolver.resolve(rotated.did)).not.toBeNull();
      files[webvhLogUrl(rotated.did)] = webvhLogText(rotated.log.slice(0, 1));
      expect(await resolver.resolve(rotated.did)).toBeNull();
      expect(resolver.lastFailure(rotated.did)?.detail).toMatch(/ends at version 1, before version 2, which this verifier has seen/);
    });

    it('refuses a log that holds another entry at a version the resolver has seen', async () => {
      const files = logOf(rotated);
      const resolver = new DidWebvhResolver(serving(files), { cacheTtl: 0, ...fresh() });
      expect(await resolver.resolve(rotated.did)).not.toBeNull();
      const fork = await updateWebvhLog({ did: rotated.did, log: rotated.log.slice(0, 1) }, { signer: updateKey, updated: '2026-02-02T00:00:00Z' });
      files[webvhLogUrl(rotated.did)] = webvhLogText(fork.log);
      expect(await resolver.resolve(rotated.did)).toBeNull();
      expect(resolver.lastFailure(rotated.did)?.detail).toMatch(/another entry at version 2/);
    });

    it('refuses the log from before a deactivation it has seen, so a rollback never undoes one', async () => {
      const deactivated = await deactivateWebvhLog(rotated, updateKey, MARCH);
      const files = logOf(deactivated);
      const resolver = new DidWebvhResolver(serving(files), { cacheTtl: 0, ...fresh() });
      expect(await resolver.resolve(rotated.did)).toBeNull();
      expect(resolver.lastFailure(rotated.did)?.detail).toMatch(/it is deactivated/);
      files[webvhLogUrl(rotated.did)] = webvhLogText(rotated.log);
      expect(await resolver.resolve(rotated.did)).toBeNull();
      expect(resolver.lastFailure(rotated.did)?.detail).toMatch(/ends at version 2, before version 3, which this verifier has seen/);
    });

    describe('says whether the DID may resolve later', () => {
      /** What a resolver that saw `seen` says of `served`, with `store` (default: the library's own) keeping the versions. */
      const failureOf = async (seen: WebvhLog, served: readonly DIDLogEntry[], store: WebvhVersionStore = new WebvhVersionsSeen()) => {
        const files = logOf(seen);
        const resolver = new DidWebvhResolver(serving(files), { cacheTtl: 0, versionsSeen: store });
        await resolver.resolve(seen.did);
        files[webvhLogUrl(seen.did)] = webvhLogText(served);
        expect(await resolver.resolve(seen.did)).toBeNull();
        return resolver.lastFailure(seen.did)?.cause;
      };
      /** The library's store as an operator's that words its refusals its own way, and answers `lastSeen` as `says` does. */
      const wordedOtherwise = (says: (store: WebvhVersionsSeen, did: string) => ReturnType<WebvhVersionStore['lastSeen']>): WebvhVersionStore => {
        const store = new WebvhVersionsSeen();
        return { admit: async (did, log) => (store.admit(did, log) === undefined ? undefined : 'is not the one on record'), lastSeen: (did) => says(store, did) };
      };

      it('which one whose log ends before a version seen may, once its host serves the log whole', async () => {
        expect(await failureOf(rotated, rotated.log.slice(0, 1))).toBe('unavailable');
      });

      it('which one whose log holds another entry at a version seen may not, whatever the log\'s length', async () => {
        const start = { did: rotated.did, log: rotated.log.slice(0, 1) };
        const fork = await updateWebvhLog(start, { signer: updateKey, updated: '2026-02-02T00:00:00Z' });
        expect(await failureOf(rotated, fork.log)).toBe('invalid_document');
        const longer = await updateWebvhLog(fork, { signer: updateKey, updated: MARCH });
        expect(await failureOf(rotated, longer.log)).toBe('invalid_document');
      });

      it('which one seen deactivated may not, though its log now ends before that', async () => {
        const deactivated = await deactivateWebvhLog(rotated, updateKey, MARCH);
        expect(await failureOf(deactivated, rotated.log)).toBe('invalid_document');
      });

      it('by the version the store keeps, however an operator\'s store words its refusal', async () => {
        expect(await failureOf(rotated, rotated.log.slice(0, 1), wordedOtherwise((store, did) => store.lastSeen(did)))).toBe('unavailable');
      });

      it('without checking the log again for each that asks at once after it', async () => {
        const files = logOf(rotated);
        const provider = serving(files);
        const resolver = new DidWebvhResolver(provider, { cacheTtl: 60_000, ...fresh() });
        await resolver.resolve(rotated.did);
        resolver.clearCache();
        files[webvhLogUrl(rotated.did)] = webvhLogText(rotated.log.slice(0, 1));
        for (let i = 0; i < 5; i++) expect(await resolver.resolve(rotated.did)).toBeNull();
        expect(provider.requests).toHaveLength(2);
        expect(resolver.lastFailure(rotated.did)?.cause).toBe('unavailable');
      });

      it('as a refusal, where the store refuses the log and does not say what version it keeps', async () => {
        expect(await failureOf(rotated, rotated.log.slice(0, 1), wordedOtherwise(() => { throw new Error('the store is down'); }))).toBe('invalid_document');
        expect(await failureOf(rotated, rotated.log.slice(0, 1), wordedOtherwise(() => undefined))).toBe('invalid_document');
      });
    });

    it('keeps the last version of a log it refuses for its policy, once the log itself verifies', async () => {
      const files = logOf(rotated);
      const strict = new DidWebvhResolver(serving(files), { cacheTtl: 0, requireWitnesses: true, ...fresh() });
      expect(await strict.resolve(rotated.did)).toBeNull();
      expect(strict.lastFailure(rotated.did)?.detail).toMatch(/names no witnesses/);
      files[webvhLogUrl(rotated.did)] = webvhLogText(rotated.log.slice(0, 1));
      expect(await strict.resolve(rotated.did)).toBeNull();
      expect(strict.lastFailure(rotated.did)?.detail).toMatch(/ends at version 1, before version 2/);
    });

    it('takes a log that extends the version seen, and the cache keeps no version once cleared', async () => {
      const files = { [webvhLogUrl(rotated.did)]: webvhLogText(rotated.log.slice(0, 1)) };
      const resolver = new DidWebvhResolver(serving(files), { cacheTtl: 60_000, ...fresh() });
      expect(keysOf(await resolver.resolve(rotated.did))).toEqual([firstDocumentKey.multikey]);
      files[webvhLogUrl(rotated.did)] = webvhLogText(rotated.log);
      resolver.clearCacheEntry(rotated.did);
      expect(keysOf(await resolver.resolve(rotated.did))).toEqual([secondDocumentKey.multikey]);
      files[webvhLogUrl(rotated.did)] = webvhLogText(rotated.log.slice(0, 1));
      resolver.clearCache();
      expect(await resolver.resolve(rotated.did)).toBeNull();
    });
  });

  it('refuses options it cannot read, and a signing time that is not an instant, at the call', async () => {
    expect(() => new DidWebvhResolver(serving({}), { requireWitnesses: 'yes' as unknown as boolean })).toThrow(/requireWitnesses/);
    expect(() => new DidWebvhResolver(serving({}), { versionsSeen: {} as unknown as WebvhVersionsSeen })).toThrow(/versionsSeen/);
    const resolver = new DidWebvhResolver(serving(logOf(rotated)), fresh());
    await expect(resolver.resolve(rotated.did, { signedAt: new Date('not a date') })).rejects.toThrow(TypeError);
    await expect(resolver.resolve(rotated.did, { signedAt: '2026-01-01' as unknown as Date })).rejects.toThrow(/signedAt/);
  });

  it('resolves each call at the signing time that call gives, from one read of the log, and caches each apart', async () => {
    const provider = serving(logOf(rotated));
    const resolver = new DidWebvhResolver(provider, { cacheTtl: 60_000, ...fresh() });
    expect(keysOf(await resolver.resolve(rotated.did))).toEqual([secondDocumentKey.multikey]);
    expect(keysOf(await resolver.resolve(rotated.did, { signedAt: new Date('2026-01-15T00:00:00Z') }))).toEqual([firstDocumentKey.multikey]);
    expect(keysOf(await resolver.resolve(rotated.did, { signedAt: new Date('2026-01-15T00:00:00Z') }))).toEqual([firstDocumentKey.multikey]);
    expect(keysOf(await resolver.resolve(rotated.did))).toEqual([secondDocumentKey.multikey]);
    expect(provider.requests).toHaveLength(1);
  });
});

describe('the versions seen a process shares', () => {
  let shared: WebvhLog;
  beforeAll(async () => {
    const created = await createWebvhLog({
      location: { host: 'shared.example.com' },
      updateKey,
      documentKey: firstDocumentKey,
      created: JANUARY,
    });
    shared = await updateWebvhLog(created, { signer: updateKey, updated: FEBRUARY, documentKey: secondDocumentKey });
  });

  it('is what every resolver built with no store of its own holds a log to, at any signing time', async () => {
    expect(await new DidWebvhResolver(serving(logOf(shared)), { cacheTtl: 0 }).resolve(shared.did)).not.toBeNull();
    const evidence = new DidWebvhResolver(serving(logOf({ did: shared.did, log: shared.log.slice(0, 1) })), { cacheTtl: 0 });
    expect(await evidence.resolve(shared.did, { signedAt: new Date('2026-02-16T00:00:00Z') })).toBeNull();
    expect(evidence.lastFailure(shared.did)?.detail).toMatch(/ends at version 1, before version 2, which this verifier has seen/);
  });

  it('keeps a resolver from serving a cached document older than a version another resolver has seen since', async () => {
    const versionsSeen = new WebvhVersionsSeen();
    const files = logOf({ did: shared.did, log: shared.log.slice(0, 1) });
    const provider = serving(files);
    const cached = new DidWebvhResolver(provider, { cacheTtl: 60_000, versionsSeen });
    expect(keysOf(await cached.resolve(shared.did))).toEqual([firstDocumentKey.multikey]);
    expect(keysOf(await new DidWebvhResolver(serving(logOf(shared)), { versionsSeen }).resolve(shared.did))).toEqual([secondDocumentKey.multikey]);
    files[webvhLogUrl(shared.did)] = webvhLogText(shared.log);
    expect(keysOf(await cached.resolve(shared.did))).toEqual([secondDocumentKey.multikey]);
    expect(provider.requests).toHaveLength(2);
  });

  it('tells the store which DIDs are roots the operator pins, so a bounded store never forgets them', async () => {
    const versionsSeen = new WebvhVersionsSeen({ maxDids: 1 });
    await new DidWebvhResolver(serving(logOf(shared)), { cacheTtl: 0, versionsSeen, trustedRootIssuers: [shared.did] }).resolve(shared.did);
    for (let index = 0; index < 3; index++) versionsSeen.admit(`did:webvh:Qm:other-${index}.example`, { versionIds: ['1-a', '2-b'], deactivated: false });
    expect(versionsSeen.lastSeen(shared.did)?.number).toBe(2);
  });

  it('refuses the DID as unavailable when a store of the operator\'s fails, so no log is taken that it could not hold', async () => {
    const failing = {
      admit: async () => {
        throw new Error('the store is down');
      },
      lastSeen: async () => undefined,
    };
    const resolver = new DidWebvhResolver(serving(logOf(shared)), { cacheTtl: 0, versionsSeen: failing });
    expect(await resolver.resolve(shared.did)).toBeNull();
    expect(resolver.lastFailure(shared.did)).toMatchObject({ cause: 'unavailable' });
  });

  it('reads the log again when a store of the operator\'s cannot say whether a cached document is current', async () => {
    const versionsSeen = new WebvhVersionsSeen();
    let lastSeenFails = false;
    const store = {
      admit: (did: string, log: Parameters<WebvhVersionsSeen['admit']>[1]) => versionsSeen.admit(did, log),
      lastSeen: async (did: string) => {
        if (lastSeenFails) throw new Error('the store is down');
        return versionsSeen.lastSeen(did);
      },
    };
    const provider = serving(logOf(shared));
    const resolver = new DidWebvhResolver(provider, { cacheTtl: 60_000, versionsSeen: store });
    expect(await resolver.resolve(shared.did)).not.toBeNull();
    expect(await resolver.resolve(shared.did)).not.toBeNull();
    expect(provider.requests).toHaveLength(1);
    lastSeenFails = true;
    expect(await resolver.resolve(shared.did)).not.toBeNull();
    expect(provider.requests).toHaveLength(2);
  });
});

describe('resolveWebvhLog', () => {
  it('reads every file through the reader it is given, and reports what the reader threw', async () => {
    const asked: string[] = [];
    const failure = new Error('refused by the reader');
    const result = await resolveWebvhLog(rotated.did, async (url) => {
      asked.push(url);
      throw failure;
    }, { ...fresh(), timeoutMs: 5_000 });
    expect(asked).toEqual([webvhLogUrl(rotated.did)]);
    expect(result).toMatchObject({ ok: false, failure: { kind: 'read', url: webvhLogUrl(rotated.did), error: failure } });
  });

  it('refuses a DID the method can name no location for, and reads nothing', async () => {
    const read = vi.fn(async () => '');
    const result = await resolveWebvhLog('did:webvh:QmNoHost', read, { ...fresh(), timeoutMs: 5_000 });
    expect(result).toEqual({ ok: false, failure: { kind: 'refused', reason: 'it names no location its log can be read from' } });
    expect(read).not.toHaveBeenCalled();
  });

  it('refuses the DID while its entry in force states a verification method without a controller, and not before that entry', async () => {
    const genesis = bare.log[0]!;
    const careless = {
      versionId: '',
      versionTime: FEBRUARY,
      parameters: {},
      state: {
        ...(genesis.state as Record<string, unknown>),
        verificationMethod: [{ id: `${bare.did}#key-1`, type: 'Multikey', publicKeyMultibase: firstDocumentKey.multikey }],
      },
      proof: [],
    } as unknown as DIDLogEntry;
    const log = await resealed([genesis, careless], 1, [updateKey]);
    const read = async () => webvhLogText(log);
    const live = await resolveWebvhLog(bare.did, read, { ...fresh(), timeoutMs: 5_000 });
    expect(live).toMatchObject({
      ok: false,
      failure: { kind: 'refused', reason: 'its document has a verification method without an id, a type and a controller' },
      verifiedLog: { logText: webvhLogText(log) },
    });
    const before = await resolveWebvhLog(bare.did, read, { ...fresh(), timeoutMs: 5_000, signedAt: new Date('2026-01-15T00:00:00Z') });
    expect(before).toMatchObject({ ok: true, document: { id: bare.did } });
  });

  it('returns every versionId of the log, first to last', async () => {
    const result = await resolveWebvhLog(rotated.did, async () => webvhLogText(rotated.log), { ...fresh(), timeoutMs: 5_000 });
    expect(result).toMatchObject({ ok: true, versionIds: rotated.log.map((entry) => entry.versionId), logUrl: webvhLogUrl(rotated.did) });
  });

  it('makes the same log from the same keys and times, byte for byte', async () => {
    const again = await createWebvhLog({
      location: { host: 'org.example.com' },
      updateKey: webvhKey('update-1'),
      documentKey: webvhKey('document-1'),
      created: JANUARY,
    });
    expect(webvhLogText(again.log)).toBe(webvhLogText(bare.log));
  });
});
