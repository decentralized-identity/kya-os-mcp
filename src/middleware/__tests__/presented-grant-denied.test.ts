/**
 * A grant the operator's list denies, as `createPresentedGrantCheck` answers it. The list is asked
 * only once the chain has verified, its signatures, its audience and its root, so a denial is of a
 * grant that was real, and the refusal then carries it as a verified grant: whose it was, which
 * agent, which wallet. A refusal that comes before the list, or that is not the list's, carries none.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { gateServer, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Grant, type Person, type Wallet,
} from './helpers/entry-notes.js';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import type { OperatorList, OperatorListEntry } from '../../delegation/operator-list.js';
import type { DIDDocument, DIDResolver, StatusListResolver } from '../../delegation/vc-verifier.types.js';
import type { FetchProvider } from '../../providers/base.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import { createPresentedGrantCheck, type PresentedGrantVerdict } from '../presented-grant-check.js';

const WALLET = 'did:web:wallet.example';
const PERSON = 'did:web:person.example';
const LIST = 'https://lists.wallet.example/1';
const CALL = { toolName: 'orders.place', args: { item: 'tea' } };

let wallet: Wallet;
let person: Person;
let agent: Agent;
let server: GateServer;
let grant: Grant;
let note: string;
const documents = new Map<string, DIDDocument>();
const resolver: DIDResolver = { resolve: async (did) => documents.get(did) ?? null };
const nothingServed = { fetch: async () => new Response('not found', { status: 404 }) } as unknown as FetchProvider;
const clear: StatusListResolver = { checkStatus: async () => false };

beforeAll(async () => {
  [wallet, person, agent, server] = await Promise.all([walletAt(WALLET), personAt(PERSON), anAgent(), gateServer()]);
  grant = await grantBy(person, agent.did, entryOn(LIST), server.did, (payload) => {
    payload.vc.credentialSubject.delegation.metadata = { callRecords: WALLET };
  });
  note = await entryNoteOf(wallet, grant);
  for (const document of [wallet.document, person.document([listSignerService(WALLET)])]) documents.set(document.id, document);
});

/** A check with `operatorList`, and what the list was asked. */
function checkWith(answer: (entry: OperatorListEntry) => unknown, statusListResolver: StatusListResolver = clear) {
  const asked: OperatorListEntry[] = [];
  const operatorList: OperatorList = { isDenied: async (entry) => (asked.push(entry), answer(entry) as boolean) };
  const check = createPresentedGrantCheck({
    cryptoProvider: new NodeCryptoProvider(),
    delegation: { statusListResolver, fetchProvider: nothingServed, didResolver: resolver },
    nonceCache: new MemoryNonceCacheProvider(),
  });
  /** The check of the grant presented, with the agent's proof of the call where `proved`: one proof serves one call. */
  const verdict = async (presented: string = grant.jwt, serverDid: string = server.did, proved = false): Promise<PresentedGrantVerdict> =>
    check.check(
      { ...CALL, grant: presented, entryNote: note, ...(proved ? { holderProof: await proofBy(agent, { ...CALL, audience: serverDid, grant: grant.jwt }) } : {}) },
      { serverDid, trustedRootWallets: [WALLET], operatorList },
    );
  return { verdict, asked };
}

describe('a grant the operator denies', () => {
  it('is refused as revoked, and carries the grant as verified: its id, agent, root, wallet and scopes', async () => {
    const taken = await checkWith(() => false).verdict(grant.jwt, server.did, true);
    expect(taken).toMatchObject({ valid: true });
    // The walk reports a chain's end only for a chain that passed, so a denied grant has no expiresAt.
    const { expiresAt: _expiresAt, ...held } = (taken as Extract<PresentedGrantVerdict, { valid: true }>).grant;
    const { verdict, asked } = checkWith(() => true);
    const denied = await verdict();
    expect(denied).toMatchObject({ valid: false, stage: 'grant', code: 'delegation_revoked', verified: held });
    expect(asked.length).toBeGreaterThan(0);
    expect(JSON.parse(JSON.stringify(denied))).not.toHaveProperty('verified');
  });

  it('is the same grant whether the list denies it by its id or by its agent', async () => {
    const byId = await checkWith((entry) => entry.grantId === (grantIdOf(grant))).verdict();
    const byAgent = await checkWith((entry) => entry.agentDid === agent.did).verdict();
    expect(byId).toMatchObject({ valid: false, code: 'delegation_revoked', verified: { agentDid: agent.did, rootIssuer: PERSON, wallet: WALLET } });
    expect(byAgent).toMatchObject({ valid: false, code: 'delegation_revoked', verified: { agentDid: agent.did, rootIssuer: PERSON, wallet: WALLET } });
  });
});

/** The id the operator's list is asked about for `grant`: what the check says of the same grant when it takes it. */
const grantIdOf = (made: Grant): string => made.payload.jti;

describe('a refusal that is not the operator\'s denial of a verified grant', () => {
  const refusedWith = async (verdict: Promise<PresentedGrantVerdict>) => {
    const answer = await verdict;
    expect(answer.valid).toBe(false);
    expect(answer).not.toHaveProperty('verified');
    return answer;
  };

  it('carries none when the list cannot answer', async () => {
    expect(await refusedWith(checkWith(() => { throw new Error('down'); }).verdict())).toMatchObject({ code: 'status_unavailable' });
  });

  it('carries none, and the list is not asked, for a grant made for another server', async () => {
    const { verdict, asked } = checkWith(() => true);
    await refusedWith(verdict(grant.jwt, 'did:web:other-server.example'));
    expect(asked).toEqual([]);
  });

  it('carries none, and the list is not asked, for a grant whose signature was changed', async () => {
    const [header, payload, signature] = grant.jwt.split('.') as [string, string, string];
    const { verdict, asked } = checkWith(() => true);
    // One character of the signature that is a whole sixth of its bytes, made another, so the signature is never what it was.
    const at = signature.length - 3;
    const changed = `${signature.slice(0, at)}${signature[at] === 'A' ? 'B' : 'A'}${signature.slice(at + 1)}`;
    await refusedWith(verdict(`${header}.${payload}.${changed}`));
    expect(asked).toEqual([]);
  });

  it('carries none, and the list is not asked, when the status list says the grant is revoked', async () => {
    const { verdict, asked } = checkWith(() => true, { checkStatus: async () => true });
    await refusedWith(verdict());
    expect(asked).toEqual([]);
  });

  it('carries none for a grant the list lets through', async () => {
    const answer = await checkWith(() => false).verdict(grant.jwt, server.did, true);
    expect(answer).toMatchObject({ valid: true });
    expect(answer).not.toHaveProperty('verified');
  });
});
