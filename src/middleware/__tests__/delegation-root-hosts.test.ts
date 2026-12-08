/**
 * The delegation gate with `delegation.trustedRootHosts`: a chain whose root is a did:webvh DID at
 * a listed host, with any port dropped, runs the tool beside the roots `trustedRootIssuers` pins,
 * and any other root is refused before anything is read. A DID the hosts admit is not pinned: its
 * log is read under the private-network rule, as an unlisted DID's is, so on a local host it is
 * refused outside development, where a DID `trustedRootIssuers` names is read wherever it is.
 * The client is told `delegation_invalid` for each refusal; each case reads the code the gate
 * logged for the operator. Real Ed25519 keys sign every log and every delegation.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { delegationGate, type GateOptions } from './helpers/delegation-gate.js';
import { keyFromJwk, signedCredential } from '../../__tests__/utils/delegation-credentials.js';
import { createWebvhLog, webvhKey, webvhLogText, webvhLogUrl, type WebvhKey, type WebvhLog } from '../../delegation/__tests__/helpers/webvh-logs.js';
import type { KyaOsDelegationConfig } from '../with-kya-os.config-types.js';
import type { FetchProvider } from '../../providers/base.js';

const updateKey = webvhKey('root-hosts-update-1');
const documentKey = webvhKey('root-hosts-document-1');
const WALLET = 'wallet.example';

/** The issuer's key as an identity that signs delegations as `did`, under `#key-1`, the id its log lists. */
const signer = (did: string, key: WebvhKey = documentKey) =>
  keyFromJwk(did, `${did}#key-1`, { x: key.publicJwk.x, d: Buffer.from(key.seedHex, 'hex').toString('base64url') });

/** A did:webvh issuer at `host`, a port included, whose log lists the issuer's key. */
const issuerAt = (host: string): Promise<WebvhLog> => createWebvhLog({ location: { host }, updateKey, documentKey, created: '2026-01-01T00:00:00Z' });

let atWallet: WebvhLog;
let atWalletPort: WebvhLog;
let atOther: WebvhLog;
let organisation: WebvhLog;
let local: WebvhLog;
/** Every URL a gate of this file requested, in order. */
const requested: string[] = [];
/** A provider serving every log above where its DID names it, and 404 for any other URL. */
let fetchProvider: FetchProvider;

beforeAll(async () => {
  [atWallet, atWalletPort, atOther, organisation, local] = await Promise.all(
    [WALLET, `${WALLET}:8443`, 'other.example', 'org.example', 'wallet.localhost:8443'].map(issuerAt),
  );
  const files = new Map([atWallet, atWalletPort, atOther, organisation, local].map((log) => [webvhLogUrl(log.did), webvhLogText(log.log)]));
  fetchProvider = {
    fetch: async (url: string) => {
      requested.push(url);
      const body = files.get(url);
      return body === undefined ? new Response('not found', { status: 404 }) : new Response(body, { status: 200 });
    },
  } as unknown as FetchProvider;
});

/**
 * What a gate built with `options` and `delegation` did with a root delegation `did` signs, and the
 * URLs it requested to: `ran`, the code it logged for a refusal, or the error that building the
 * gate threw, as a value.
 */
async function answer(did: string, delegation: KyaOsDelegationConfig, options: Omit<GateOptions, 'config' | 'resolution'> = {}) {
  requested.length = 0;
  const outcome = await delegationGate({ ...options, config: delegation, resolution: { fetchProvider } }).then(
    async (gate) => gate.coded(await signedCredential(signer(did))),
    (error: Error) => `threw ${error.name}: ${error.message}`,
  );
  return { outcome, requested: [...requested] };
}

describe('delegation.trustedRootHosts', () => {
  it('runs the tool for a did:webvh root at a listed host, with or without a port, with no trustedRootIssuers', async () => {
    const hosts = { trustedRootHosts: [WALLET] };
    expect([await answer(atWallet.did, hosts), await answer(atWalletPort.did, hosts)]).toEqual([
      { outcome: 'ran', requested: [webvhLogUrl(atWallet.did)] },
      { outcome: 'ran', requested: [webvhLogUrl(atWalletPort.did)] },
    ]);
  });

  it('refuses, before any read, a did:webvh root at another host and a did:web root at a listed one', async () => {
    const hosts = { trustedRootHosts: [WALLET] };
    expect([await answer(atOther.did, hosts), await answer(`did:web:${WALLET}`, hosts)]).toEqual([
      { outcome: 'untrusted_root', requested: [] },
      { outcome: 'untrusted_root', requested: [] },
    ]);
  });

  it('stands beside trustedRootIssuers: a root either admits runs the tool, and one neither admits is refused', async () => {
    const both = { trustedRootIssuers: [organisation.did], trustedRootHosts: [WALLET] };
    const outcomes = [];
    for (const did of [organisation.did, atWallet.did, atOther.did]) outcomes.push((await answer(did, both)).outcome);
    expect(outcomes).toEqual(['ran', 'ran', 'untrusted_root']);
  });

  it('reads the log of a root it admits under the private-network rule, where a root trustedRootIssuers pins is read on any host', async () => {
    const hosts = { trustedRootHosts: ['wallet.localhost'] };
    const pinned = { trustedRootIssuers: [local.did] };
    const outcomes = [
      await answer(local.did, hosts),
      await answer(local.did, hosts, { development: true }),
      await answer(local.did, pinned),
    ];
    expect(outcomes).toEqual([
      { outcome: 'host_refused', requested: [] },
      { outcome: 'ran', requested: [webvhLogUrl(local.did)] },
      { outcome: 'ran', requested: [webvhLogUrl(local.did)] },
    ]);
  });

  it('is refused with a TypeError naming it as the middleware is built, when it is not a list of host names or allowAnyRootIssuer is true beside it', async () => {
    const refusals = [
      (await answer(atWallet.did, { trustedRootHosts: WALLET as unknown as string[] })).outcome,
      (await answer(atWallet.did, { trustedRootHosts: [`https://${WALLET}`] })).outcome,
      (await answer(atWallet.did, { trustedRootHosts: [WALLET], allowAnyRootIssuer: true })).outcome,
    ];
    const rule = 'delegation.trustedRootHosts must be an array of host names, each in lower case with no scheme, port, path or wildcard';
    expect(refusals).toEqual([
      `threw TypeError: [kya-os] ${rule} (got a string)`,
      `threw TypeError: [kya-os] ${rule} (got an array with an entry "https://${WALLET}")`,
      'threw TypeError: [kya-os] delegation.allowAnyRootIssuer is true and delegation.trustedRootHosts is set, and they ' +
        'contradict each other: the list names the only hosts whose did:webvh DIDs to trust, and allowAnyRootIssuer ' +
        'trusts every issuer. Set one or the other.',
    ]);
  });
});
