/**
 * The delegation gate and a did:webvh issuer (SPEC-ENTITY-CARD.md §5.5): the gate resolves the
 * issuer from its verified log, holds it to the policy `delegation.didWebvh` sets, and to the last
 * version of each log the process has seen, so that no verifier of the process takes a log older
 * than one another has seen. Real Ed25519 keys sign every log and every delegation.
 */

import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { delegationGate } from './helpers/delegation-gate.js';
import { keyFromJwk, signedCredential } from '../../__tests__/utils/delegation-credentials.js';
import { DidWebvhResolver } from '../../delegation/did-webvh-resolver.js';
import { logger } from '../../logging/index.js';
import { WebvhVersionsSeen } from '../../delegation/did-webvh-seen.js';
import {
  createWebvhLog,
  updateWebvhLog,
  webvhKey,
  webvhLogText,
  webvhLogUrl,
  type WebvhKey,
  type WebvhLog,
} from '../../delegation/__tests__/helpers/webvh-logs.js';
import type { FetchProvider } from '../../providers/base.js';

const updateKey = webvhKey('gate-update-1');
const documentKey = webvhKey('gate-document-1');

/** The issuer's key as an identity that signs delegations as `did`, under `#key-1`, the id its log lists. */
const signer = (did: string, key: WebvhKey) =>
  keyFromJwk(did, `${did}#key-1`, { x: key.publicJwk.x, d: Buffer.from(key.seedHex, 'hex').toString('base64url') });

/** A provider serving `files`, URL to body, and 404 for any other URL. */
const serving = (files: Record<string, string>) => ({
  fetch: async (url: string) => {
    const body = files[url];
    return body === undefined ? new Response('not found', { status: 404 }) : new Response(body, { status: 200 });
  },
}) as unknown as FetchProvider;

/** The log of `fixture`, or of its first `entries` entries, served where its DID names it. */
const logOf = (fixture: WebvhLog, entries = fixture.log.length) => ({
  [webvhLogUrl(fixture.did)]: webvhLogText(fixture.log.slice(0, entries)),
});

/** A did:webvh issuer at `host` whose log has two entries, both listing the issuer's key. */
async function issuerAt(host: string): Promise<WebvhLog> {
  const created = await createWebvhLog({ location: { host }, updateKey, documentKey, created: '2026-01-01T00:00:00Z' });
  return updateWebvhLog(created, { signer: updateKey, updated: '2026-02-01T00:00:00Z' });
}

let issuer: WebvhLog;

beforeAll(async () => {
  issuer = await issuerAt('issuer.example.com');
});

describe('the delegation gate and a did:webvh issuer', () => {
  it('runs the tool for a delegation signed with the key the issuer log lists', async () => {
    const gate = await delegationGate({ trustedRootIssuers: [issuer.did], resolution: { fetchProvider: serving(logOf(issuer)) } });
    expect(await gate.call(await signedCredential(signer(issuer.did, documentKey)))).toBe('ran');
  });

  it('refuses it when delegation.didWebvh requires witnesses and the log names none', async () => {
    const gate = await delegationGate({
      trustedRootIssuers: [issuer.did],
      resolution: { fetchProvider: serving(logOf(issuer)) },
      config: { didWebvh: { requireWitnesses: true } },
    });
    expect(await gate.call(await signedCredential(signer(issuer.did, documentKey)))).toBe('delegation_invalid');
    expect(gate.runs()).toBe(0);
  });

  it('says a delegation may be taken later when its issuer log ends before a version seen, and takes it once the log is whole again', async () => {
    const cut = await issuerAt('cut-back.example.com');
    const files = logOf(cut);
    await new DidWebvhResolver(serving(files)).resolve(cut.did);
    files[webvhLogUrl(cut.did)] = webvhLogText(cut.log.slice(0, 1));
    const gate = await delegationGate({ trustedRootIssuers: [cut.did], resolution: { fetchProvider: serving(files) } });
    const delegation = await signedCredential(signer(cut.did, documentKey));
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() });
    try {
      expect(await gate.logged(delegation)).toBe('did_unavailable (transient)');
      Object.assign(files, logOf(cut));
      vi.setSystemTime(Date.now() + 30_000);
      expect(await gate.logged(delegation)).toBe('ran');
    } finally {
      vi.useRealTimers();
    }
  });

  it('refuses for good one whose issuer log holds another entry at a version seen', async () => {
    const forked = await issuerAt('forked.example.com');
    await new DidWebvhResolver(serving(logOf(forked))).resolve(forked.did);
    const fork = await updateWebvhLog({ did: forked.did, log: forked.log.slice(0, 1) }, { signer: updateKey, updated: '2026-02-02T00:00:00Z' });
    const gate = await delegationGate({ trustedRootIssuers: [forked.did], resolution: { fetchProvider: serving(logOf({ did: forked.did, log: fork.log })) } });
    expect(await gate.logged(await signedCredential(signer(forked.did, documentKey)))).toBe('did_invalid');
  });

  it('holds the issuer log to the versions the process has seen, by default', async () => {
    const rolled = await issuerAt('rolled-back.example.com');
    expect(await new DidWebvhResolver(serving(logOf(rolled))).resolve(rolled.did)).not.toBeNull();
    const gate = await delegationGate({ trustedRootIssuers: [rolled.did], resolution: { fetchProvider: serving(logOf(rolled, 1)) } });
    expect(await gate.call(await signedCredential(signer(rolled.did, documentKey)))).toBe('delegation_invalid');
    expect(gate.runs()).toBe(0);
  });

  it('holds it to the store delegation.didWebvh names, in place of the process store', async () => {
    const versionsSeen = new WebvhVersionsSeen();
    versionsSeen.admit(issuer.did, { versionIds: issuer.log.map((entry) => entry.versionId), deactivated: false });
    const gate = await delegationGate({
      trustedRootIssuers: [issuer.did],
      resolution: { fetchProvider: serving(logOf(issuer, 1)) },
      config: { didWebvh: { versionsSeen } },
    });
    expect(await gate.call(await signedCredential(signer(issuer.did, documentKey)))).toBe('delegation_invalid');
  });
});

describe('which resolver decides a did:webvh DID', () => {
  /** A did:webvh resolver of the host's that requires witnesses, reading the issuer log the gate's own reads too. */
  const requiringWitnesses = () =>
    new DidWebvhResolver(serving(logOf(issuer)), { requireWitnesses: true, versionsSeen: new WebvhVersionsSeen() });

  it('is the resolver delegation.didResolvers configures for did:webvh, whose refusal is final', async () => {
    const gate = await delegationGate({
      trustedRootIssuers: [issuer.did],
      resolution: { fetchProvider: serving(logOf(issuer)) },
      config: { didResolvers: { webvh: requiringWitnesses() } },
    });
    expect(await gate.call(await signedCredential(signer(issuer.did, documentKey)))).toBe('delegation_invalid');
    expect(gate.runs()).toBe(0);
  });

  it('is the host\'s own resolver when it declares did:webvh among its methods, whose refusal is final', async () => {
    const strict = requiringWitnesses();
    for (const didResolver of [strict, { methods: ['webvh'], resolve: (did: string) => strict.resolve(did) }]) {
      const gate = await delegationGate({
        trustedRootIssuers: [issuer.did],
        resolution: { fetchProvider: serving(logOf(issuer)) },
        config: { didResolver },
      });
      expect(await gate.call(await signedCredential(signer(issuer.did, documentKey)))).toBe('delegation_invalid');
      expect(gate.runs()).toBe(0);
    }
  });

  it('is never the host\'s own resolver when it does not declare did:webvh, whatever it answers', async () => {
    const strict = requiringWitnesses();
    let asked = 0;
    const wrapper = { resolve: (did: string) => { asked += 1; return strict.resolve(did); } };
    const reportingEverything = {
      resolve: async () => {
        asked += 1;
        return null;
      },
      lastFailure: () => ({ cause: 'invalid_document' as const, detail: 'This resolver serves another method' }),
    };
    for (const didResolver of [wrapper, reportingEverything]) {
      const gate = await delegationGate({
        trustedRootIssuers: [issuer.did],
        resolution: { fetchProvider: serving(logOf(issuer)) },
        config: { didResolver },
      });
      expect(await gate.call(await signedCredential(signer(issuer.did, documentKey)))).toBe('ran');
    }
    expect(asked).toBe(0);
  });
});

describe('a host resolver the gate does not ask for a did:webvh DID', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** The warnings logged that name the two ways to keep a did:webvh policy of the host's. */
  const skipWarnings = (warn: { mock: { calls: unknown[][] } }) =>
    warn.mock.calls.map(([line]) => String(line)).filter((line) => line.includes("methods: ['webvh']"));

  it('is named in one warning for each middleware, the first time it is passed over, with the two ways to keep its policy', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const strict = new DidWebvhResolver(serving(logOf(issuer)), { requireWitnesses: true, versionsSeen: new WebvhVersionsSeen() });
    const wrapper = { resolve: (did: string) => strict.resolve(did) };
    const gate = await delegationGate({
      trustedRootIssuers: [issuer.did],
      resolution: { fetchProvider: serving(logOf(issuer)) },
      config: { didResolver: wrapper },
    });
    expect(skipWarnings(warn)).toEqual([]);
    for (let call = 0; call < 3; call++) await gate.call(await signedCredential(signer(issuer.did, documentKey)));
    expect(skipWarnings(warn)).toEqual([expect.stringMatching(/delegation\.didResolver .*did:webvh.*delegation\.didResolvers\.webvh/)]);
    const another = await delegationGate({
      trustedRootIssuers: [issuer.did],
      resolution: { fetchProvider: serving(logOf(issuer)) },
      config: { didResolver: wrapper },
    });
    await another.call(await signedCredential(signer(issuer.did, documentKey)));
    expect(skipWarnings(warn)).toHaveLength(2);
  });

  it('is not warned of when delegation.didResolvers.webvh holds the host\'s did:webvh policy', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const gate = await delegationGate({
      trustedRootIssuers: [issuer.did],
      resolution: { fetchProvider: serving(logOf(issuer)) },
      config: {
        didResolver: { resolve: async () => null },
        didResolvers: { webvh: new DidWebvhResolver(serving(logOf(issuer)), { versionsSeen: new WebvhVersionsSeen() }) },
      },
    });
    expect(await gate.call(await signedCredential(signer(issuer.did, documentKey)))).toBe('ran');
    expect(skipWarnings(warn)).toEqual([]);
  });
});

describe('two resolvers of the host\'s that both claim did:webvh', () => {
  it('are refused as the middleware is built, each named', async () => {
    const declared = new DidWebvhResolver(serving(logOf(issuer)), { versionsSeen: new WebvhVersionsSeen() });
    const configured = new DidWebvhResolver(serving(logOf(issuer)), { requireWitnesses: true, versionsSeen: new WebvhVersionsSeen() });
    for (const webvh of [configured, () => configured]) {
      await expect(
        delegationGate({
          trustedRootIssuers: [issuer.did],
          resolution: { fetchProvider: serving(logOf(issuer)) },
          config: { didResolver: declared, didResolvers: { webvh } },
        }),
      ).rejects.toThrow(new TypeError(
        "[kya-os] delegation.didResolver declares did:webvh in its methods, and delegation.didResolvers.webvh is configured too: " +
          'the gate decides a did:webvh DID with one resolver, so configure one of them',
      ));
    }
  });

  it('are not refused when the host resolver serves other methods alone', async () => {
    const gate = await delegationGate({
      trustedRootIssuers: [issuer.did],
      resolution: { fetchProvider: serving(logOf(issuer)) },
      config: {
        didResolver: { methods: ['cheqd'], resolve: async () => null },
        didResolvers: { webvh: new DidWebvhResolver(serving(logOf(issuer)), { versionsSeen: new WebvhVersionsSeen() }) },
      },
    });
    expect(await gate.call(await signedCredential(signer(issuer.did, documentKey)))).toBe('ran');
  });
});
