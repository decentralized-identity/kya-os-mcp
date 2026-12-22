/**
 * The `records` member of a grant request (REFERENCE-IMPLEMENTATION.md, "A grant request a server
 * signs"): the one place that says that a server sends call records. A server states it only when
 * asked to, and a reader takes it only as `true`.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import type { AgentIdentity } from '../../providers/base.js';
import { assertGrantRequestTerms, readGrantRequest, signGrantRequest, type GrantRequestInput } from '../grant-request.js';
import { anAgent, headerOf, NOW, payloadFor, serverAt, SHOP, signedBy, WALLET } from './helpers/grant-requests.js';

let key: AgentIdentity;
let agent: string;

beforeAll(async () => {
  ({ key } = await serverAt());
  agent = await anAgent();
});

const input = (changed: Partial<GrantRequestInput> = {}): GrantRequestInput => ({
  identity: key,
  wallets: [WALLET],
  agentDid: agent,
  scopes: ['notes:read'],
  now: NOW,
  ...changed,
});

const payloadOf = (jws: string): Record<string, unknown> => JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString('utf8'));

describe('signGrantRequest, for call records', () => {
  it('states no records by default', async () => {
    expect(payloadOf(await signGrantRequest(input()))).not.toHaveProperty('records');
  });

  it('states no records when asked for none', async () => {
    expect(payloadOf(await signGrantRequest(input({ records: false })))).not.toHaveProperty('records');
  });

  it('states `records: true` when asked to', async () => {
    expect(payloadOf(await signGrantRequest(input({ records: true })))).toMatchObject({ records: true });
  });

  it.each(['true', 'false', '', 1, 0, null, [true], {}])('rejects a non-boolean records setting (%j)', async (records) => {
    const terms = { records: records as never };
    expect(() => assertGrantRequestTerms(SHOP, terms)).toThrow(/records/);
    await expect(signGrantRequest(input(terms))).rejects.toThrow(/records/);
  });
});

describe('readGrantRequest, for call records', () => {
  it('reads `records: true`', async () => {
    const jws = await signGrantRequest(input({ records: true }));
    expect(readGrantRequest(jws)).toMatchObject({ iss: SHOP, records: true });
  });

  it('reads a request that does not state them, and says nothing of them', async () => {
    expect(readGrantRequest(await signGrantRequest(input()))).not.toHaveProperty('records');
  });

  it.each<[string, unknown]>([
    ['false', false],
    ['a string', 'true'],
    ['a number', 1],
    ['null', null],
    ['a list', [true]],
  ])('refuses records that are %s', async (_what, records) => {
    expect(readGrantRequest(await signedBy(key, headerOf(key), { ...payloadFor(agent), records }))).toBeUndefined();
  });
});

describe('assertGrantRequestTerms, for call records', () => {
  it('takes `records: true`', () => {
    expect(() => assertGrantRequestTerms(SHOP, { records: true })).not.toThrow();
  });

  it('takes `records: false` as none', () => {
    expect(() => assertGrantRequestTerms(SHOP, { records: false })).not.toThrow();
  });

  it('refuses a records that is neither true nor false, naming it', () => {
    expect(() => assertGrantRequestTerms(SHOP, { records: 'yes' as never })).toThrow(/records/);
  });
});
