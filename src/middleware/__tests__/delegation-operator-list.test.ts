/**
 * The delegation gate with `delegation.operatorList`: the server's own list of denied grants is
 * asked about the chain once it has verified, by each credential's id, as SPEC §7.8 reads it from
 * the form it came in, and the DID it was granted to. The tool runs only when the list answers
 * `false`: a denial refuses the call as `delegation_revoked`, and a list that throws or answers
 * anything else as `status_unavailable`, the code the gate logs for the operator, as the client is
 * told `delegation_invalid`. Real Ed25519 keys sign every log and every delegation.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { delegationGate } from './helpers/delegation-gate.js';
import { credentialJwt, delegationRecord, keyFromJwk, signedCredential } from '../../__tests__/utils/delegation-credentials.js';
import { createWebvhLog, webvhKey, webvhLogText, webvhLogUrl, type WebvhLog } from '../../delegation/__tests__/helpers/webvh-logs.js';
import type { OperatorList, OperatorListEntry } from '../../delegation/operator-list.js';
import type { DelegationCredential } from '../../types/protocol.js';
import type { FetchProvider } from '../../providers/base.js';

const updateKey = webvhKey('operator-list-update-1');
const documentKey = webvhKey('operator-list-document-1');
const AGENT = 'did:web:agent.example';

let issuer: WebvhLog;
let fetchProvider: FetchProvider;
/** A root delegation the issuer signs, with an id of its own. */
let granted: DelegationCredential;
/** The same delegation as a VC-JWT whose `vc` has no id and whose `jti` names it. */
let grantedJwt: string;

beforeAll(async () => {
  issuer = await createWebvhLog({ location: { host: 'issuer.example.com' }, updateKey, documentKey, created: '2026-01-01T00:00:00Z' });
  const log = webvhLogText(issuer.log);
  fetchProvider = {
    fetch: async (url: string) => (url === webvhLogUrl(issuer.did) ? new Response(log, { status: 200 }) : new Response('not found', { status: 404 })),
  } as unknown as FetchProvider;
  const key = keyFromJwk(issuer.did, `${issuer.did}#key-1`, { x: documentKey.publicJwk.x, d: Buffer.from(documentKey.seedHex, 'hex').toString('base64url') });
  granted = await signedCredential(key, { record: delegationRecord(issuer.did, { id: 'del-granted', vcId: 'urn:uuid:object-grant', subjectDid: AGENT }) });
  const { id: _id, ...withoutId } = granted;
  grantedJwt = await credentialJwt(withoutId as DelegationCredential, key, { claims: { jti: 'urn:uuid:jwt-grant' } });
});

/** A list that answers each entry by `answer`, and the entries it was asked about, in order. */
function listAnswering(answer: (entry: OperatorListEntry) => unknown) {
  const asked: OperatorListEntry[] = [];
  const operatorList: OperatorList = {
    isDenied: async (entry) => {
      asked.push(entry);
      return answer(entry) as boolean;
    },
  };
  return { operatorList, asked };
}

/** What a gate with `operatorList` did with a call with `delegation`, `ran` or the code it logged, and how often its tool ran. */
async function answer(delegation: unknown, operatorList: unknown) {
  const gate = await delegationGate({
    trustedRootIssuers: [issuer.did],
    resolution: { fetchProvider },
    config: { operatorList: operatorList as OperatorList },
  });
  const outcome = await gate.coded(delegation);
  return { outcome, runs: gate.runs() };
}

describe('delegation.operatorList', () => {
  it('is asked about the grant by the id the form it came in shows and the DID it was granted to, and the tool runs on false', async () => {
    const asked = [];
    const outcomes = [];
    for (const delegation of [granted, grantedJwt]) {
      const list = listAnswering(() => false);
      outcomes.push(await answer(delegation, list.operatorList));
      asked.push(...list.asked);
    }
    expect({ outcomes, asked }).toEqual({
      outcomes: [{ outcome: 'ran', runs: 1 }, { outcome: 'ran', runs: 1 }],
      asked: [{ grantId: 'urn:uuid:object-grant', agentDid: AGENT }, { grantId: 'urn:uuid:jwt-grant', agentDid: AGENT }],
    });
  });

  it('refuses the call as delegation_revoked, and runs nothing, when it denies the grant or the agent', async () => {
    const byGrant = listAnswering((entry) => entry.grantId === 'urn:uuid:jwt-grant');
    const byAgent = listAnswering((entry) => entry.agentDid === AGENT);
    expect([await answer(grantedJwt, byGrant.operatorList), await answer(granted, byAgent.operatorList)]).toEqual([
      { outcome: 'delegation_revoked', runs: 0 },
      { outcome: 'delegation_revoked', runs: 0 },
    ]);
  });

  it('is asked again when the gate reuses a grant it stored, so a grant it denies after a call authorizes no other, and the gate asks for one anew', async () => {
    let denied = false;
    const list = listAnswering(() => denied);
    const gate = await delegationGate({ trustedRootIssuers: [issuer.did], resolution: { fetchProvider }, config: { operatorList: list.operatorList } });
    const session = await gate.session();
    const first = await gate.callIn(session, grantedJwt);
    const reused = await gate.callIn(session);
    denied = true;
    const next = await gate.callIn(session);
    expect({ first, reused, next, runs: gate.runs(), asked: list.asked.length }).toEqual({
      first: 'ran',
      reused: 'ran',
      next: 'needs_authorization',
      runs: 2,
      asked: 3,
    });
  });

  it('refuses the call as status_unavailable, and runs nothing, when it throws or answers anything but a boolean', async () => {
    const throwing: OperatorList = {
      isDenied: async () => {
        throw new Error('list offline');
      },
    };
    const unread = listAnswering(() => 'false');
    expect([await answer(granted, throwing), await answer(granted, unread.operatorList)]).toEqual([
      { outcome: 'status_unavailable', runs: 0 },
      { outcome: 'status_unavailable', runs: 0 },
    ]);
  });

  it('is refused with a TypeError naming it as the middleware is built, unless it has an isDenied function', async () => {
    const got = new Map<unknown, string>([
      [null, 'a value of type null'],
      ['list', 'a value "list"'],
      [{}, 'an isDenied of type undefined'],
      [{ isDenied: true }, 'an isDenied of type boolean'],
      [() => false, 'an isDenied of type undefined'],
    ]);
    const refusals = [];
    for (const value of got.keys()) {
      refusals.push(await answer(granted, value).then(() => 'built', (error: Error) => `${error.name}: ${error.message}`));
    }
    expect(refusals).toEqual(
      [...got.values()].map((described) => `TypeError: [kya-os] delegation.operatorList must be an object with an isDenied function (got ${described})`),
    );
  });
});
