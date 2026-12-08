/**
 * With `trustedRootHosts` set, a chain's root is admitted by the host of its issuer's did:webvh
 * DID, with any port dropped, beside the DIDs `trustedRootIssuers` names, before anything about it
 * is verified. Either list pins the root: with one set, a root neither admits is refused. A did:web
 * DID at a listed host, a host the list names only a suffix or a parent of, and a host written in
 * another way than the URL of the log reads it are not admitted.
 */

import { describe, it, expect } from 'vitest';
import { assertTrustedRootHosts, rootAdmissionRefusal, trustedRootHostsRefusal } from '../root-admission.js';
import { validateDelegationChain } from '../chain-enforcement.js';
import type { DelegationCredential } from '../../types/protocol.js';
import { WITHHELD_SUFFIX } from '../../utils/thrown-words.js';
import { cred, resolving } from './helpers/chain-fixtures.js';

/** A SCID, as parsing a did:webvh DID requires one: its log is never read here. */
const SCID = 'QmHostScid';
/** The did:webvh DID at `host`, a port included, under `path`. */
const webvh = (host: string, ...path: string[]) => ['did:webvh', SCID, encodeURIComponent(host), ...path].join(':');
const WALLET = 'wallet.example';
const ORGANISATION = 'did:web:org.example';

/** A root credential reduced to the members admission reads. */
const root = (issuer: unknown): DelegationCredential =>
  ({ issuer, credentialSubject: { delegation: { id: 'del-1', issuerDid: issuer } } }) as unknown as DelegationCredential;

const untrusted = (issuer: string) => `untrusted_root: Root delegation del-1 is issued by "${issuer}", which is not a trusted root issuer`;

/** The refusal of a root `issuer` signs under `issuers` and `hosts`, as its code and its reason, or `undefined` when it is admitted. */
function refusalOf(issuer: string, issuers: readonly string[] | undefined, hosts: readonly string[] | undefined): string | undefined {
  const refused = rootAdmissionRefusal(root(issuer), issuers, hosts);
  return refused === undefined ? undefined : `${refused.code}: ${refused.reason}`;
}

/** What a trustedRootHosts list must be, as a refusal of one says. */
const TRUSTED_ROOT_HOSTS_RULE = 'trustedRootHosts must be an array of host names, each in lower case with no scheme, port, path or wildcard';

describe('a root admitted by its host', () => {
  it('is a did:webvh root at a listed host, with or without a port, under any path, and in any case', () => {
    const issuers = [webvh(WALLET), webvh(`${WALLET}:8443`), webvh(WALLET, 'people', 'p1'), webvh('Wallet.Example')];
    expect(issuers.map((issuer) => refusalOf(issuer, undefined, [WALLET]))).toEqual(issuers.map(() => undefined));
  });

  it('is not one at a host the list does not name, nor at a suffix, a parent or a child of a listed host', () => {
    const hosts = ['other.example', `evil${WALLET}`, `id.${WALLET}`, 'example', `${WALLET}.evil.example`, `${WALLET}.`];
    const issuers = hosts.map((host) => webvh(host));
    expect(issuers.map((issuer) => refusalOf(issuer, undefined, [WALLET]))).toEqual(issuers.map(untrusted));
  });

  it('is not a did:web root at a listed host, nor a DID of another method, nor a did:webvh DID with no SCID or location', () => {
    const issuers = [`did:web:${WALLET}`, `did:web:${WALLET}%3A8443`, `did:example:${WALLET}`, `did:webvh:${WALLET}`, `did:webvh::${WALLET}`];
    expect(issuers.map((issuer) => refusalOf(issuer, undefined, [WALLET]))).toEqual(issuers.map(untrusted));
  });

  it('stands beside the DIDs trustedRootIssuers names, which alone admit an organisation\'s did:web root', () => {
    const issuers = [ORGANISATION, webvh(WALLET), 'did:web:other.example', webvh('other.example')];
    expect(issuers.map((issuer) => refusalOf(issuer, [ORGANISATION], [WALLET]))).toEqual([
      undefined,
      undefined,
      untrusted('did:web:other.example'),
      untrusted(webvh('other.example')),
    ]);
  });

  it('pins the root alone: an empty host list with no issuer list admits no root', () => {
    expect([refusalOf(webvh(WALLET), undefined, []), refusalOf(ORGANISATION, undefined, [])]).toEqual([
      untrusted(webvh(WALLET)),
      untrusted(ORGANISATION),
    ]);
  });

  it('is refused for every root, as configuration_error, when the host list is not one', () => {
    expect(refusalOf(webvh(WALLET), [ORGANISATION], WALLET as unknown as string[])).toBe(
      `configuration_error: ${TRUSTED_ROOT_HOSTS_RULE} (got a string)`,
    );
  });
});

describe('the chain walk, with trustedRootHosts', () => {
  const chainAt = (issuer: string) => {
    const top = cred({ id: 'root', issuerDid: issuer, subjectDid: 'did:agent', scopes: ['read'] });
    const leaf = cred({ id: 'leaf', issuerDid: 'did:agent', subjectDid: 'did:tool', parentId: 'root', scopes: ['read'], audience: 'did:web:server.example' });
    return { top, leaf };
  };

  it('accepts a chain whose resolved root is at a listed host, and refuses one at another without naming its root to the presenter', async () => {
    const admitted = chainAt(webvh(WALLET));
    const refused = chainAt(webvh('other.example'));
    const deps = { trustedRootHosts: [WALLET] };
    const results = [
      await validateDelegationChain(admitted.leaf, { ...resolving([admitted.top]), ...deps }),
      await validateDelegationChain(refused.leaf, { ...resolving([refused.top]), ...deps }),
    ];
    expect(results.map((result) => (result.valid ? 'valid' : `${result.code}: ${result.reason}`))).toEqual([
      'valid',
      `untrusted_root: Delegation "leaf" descends from a root whose issuer is not a trusted root issuer${WITHHELD_SUFFIX}`,
    ]);
  });
});

describe('trustedRootHosts, as an option', () => {
  it('is a list of host names in lower case, empty or not, localhost and punycode names included', () => {
    const lists = [[], [WALLET], ['localhost'], ['xn--bcher-kva.example', 'a-b.c1.example', WALLET]];
    expect(lists.map((list) => trustedRootHostsRefusal(list))).toEqual(lists.map(() => undefined));
  });

  it('is refused, saying what it got, for anything else', () => {
    const got = new Map<unknown, string>([
      [WALLET, 'a string'],
      [null, 'a value of type null'],
      [{ hosts: [WALLET] }, 'a value of type object'],
      [[1], 'an array with an entry of type number'],
      [[''], 'an array with an entry ""'],
      [['Wallet.example'], 'an array with an entry "Wallet.example"'],
      [[`https://${WALLET}`], `an array with an entry "https://${WALLET}"`],
      [[`${WALLET}:8443`], `an array with an entry "${WALLET}:8443"`],
      [[`${WALLET}/people`], `an array with an entry "${WALLET}/people"`],
      [[`*.${WALLET}`], `an array with an entry "*.${WALLET}"`],
      [[`.${WALLET}`], `an array with an entry ".${WALLET}"`],
      [[`${WALLET}.`], `an array with an entry "${WALLET}."`],
      [[` ${WALLET}`], `an array with an entry " ${WALLET}"`],
      [['wallet..example'], 'an array with an entry "wallet..example"'],
      [['-wallet.example'], 'an array with an entry "-wallet.example"'],
      [['0x7f.1'], 'an array with an entry "0x7f.1"'],
      [['[::1]'], 'an array with an entry "[::1]"'],
    ]);
    const refusals = [...got.keys()].map((value) => trustedRootHostsRefusal(value));
    expect(refusals).toEqual([...got.values()].map((described) => `${TRUSTED_ROOT_HOSTS_RULE} (got ${described})`));
  });

  it('throws a TypeError naming the option where an API receives it, and passes when it is left out', () => {
    const thrown = (value: unknown) => {
      try {
        assertTrustedRootHosts(value, 'delegation.');
        return 'passed';
      } catch (error) {
        return `${(error as Error).name}: ${(error as Error).message}`;
      }
    };
    expect([thrown(undefined), thrown([WALLET]), thrown(WALLET)]).toEqual([
      'passed',
      'passed',
      `TypeError: [kya-os] delegation.${TRUSTED_ROOT_HOSTS_RULE} (got a string)`,
    ]);
  });
});
