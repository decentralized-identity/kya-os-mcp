/**
 * A deployment credential is issued only as its verifier reads one: the input before it is signed,
 * and the credential with its proof before it is handed back, through the one read every verifier
 * of the module makes (`readSignedDocument`).
 */
import { describe, expect, it, vi } from 'vitest';
import { MAX_DOCUMENT_DEPTH, MAX_DOCUMENT_WEIGHT, issueAgentDeployment, verifyAgentDeployment, type StatusEntry } from '../index.js';
import type { TestIdentity } from '../testing.js';
import { T0, WORKLOAD, world } from './helpers/deployment.js';

const ENTRY: StatusEntry = {
  type: 'BitstringStatusListEntry',
  statusPurpose: 'revocation',
  statusListIndex: '5',
  statusListCredential: 'https://acme.example/status/deployments',
};
/** Half a surrogate pair: text that is not well-formed Unicode, which JSON carries. */
const HALF_A_PAIR = JSON.parse('"\\ud800"') as string;
const TOO_HEAVY = new RangeError(`A deployment credential weighs at most ${MAX_DOCUMENT_WEIGHT} and nests at most ${MAX_DOCUMENT_DEPTH} levels, or no verifier reads it`);
const NO_FORM = new TypeError('A deployment credential cannot carry what the input says: it would have no canonical JSON form, which no verifier reads');

/** An entry of one bit whose message for `0x0` carries `member` beside its own: an entry's messages carry members no schema names. */
const messaging = (member: Record<string, unknown>): StatusEntry => ({
  ...ENTRY,
  statusSize: 1,
  statusMessage: [
    { status: '0x0', message: 'in force', ...member },
    { status: '0x1', message: 'revoked' },
  ],
});

/** `levels` arrays, one inside the next. */
const nested = (levels: number): unknown => JSON.parse('['.repeat(levels) + ']'.repeat(levels));

/** The signer, with a count of the documents it was asked to sign. */
function counting(signer: TestIdentity['signer']): { signer: TestIdentity['signer']; signed: () => number } {
  const signRaw = vi.fn(signer.signRaw);
  return { signer: { ...signer, signRaw }, signed: () => signRaw.mock.calls.length };
}

describe('what a deployment credential is issued from, read as its verifier reads the credential', () => {
  it.each<[string, Record<string, unknown>, Error]>([
    ['an id heavier than any credential is', { id: `urn:x:${'a'.repeat(70_000)}` }, TOO_HEAVY],
    [
      'eight status and eight registration entries naming lists by 4,000-character URLs',
      {
        status: Array.from({ length: 8 }, (_, i) => ({ ...ENTRY, statusListCredential: `https://acme.example/${'b'.repeat(4000)}${i}` })),
        registration: Array.from({ length: 8 }, (_, i) => ({ ...ENTRY, statusPurpose: 'suspension', statusListCredential: `https://acme.example/${'c'.repeat(4000)}${i}` })),
      },
      TOO_HEAVY,
    ],
    ['a status message nested deeper than any credential is', { status: [messaging({ more: nested(MAX_DOCUMENT_DEPTH) })] }, TOO_HEAVY],
    ['an id that holds half a surrogate pair', { id: `urn:x:${HALF_A_PAIR}` }, NO_FORM],
    ['a status message with a member named by half a surrogate pair', { status: [messaging({ [`k${HALF_A_PAIR}`]: 1 })] }, NO_FORM],
    ['a status message with a member that is undefined', { status: [messaging({ more: undefined })] }, NO_FORM],
    ['a status message with a member that is a date', { status: [messaging({ more: new Date(T0) })] }, NO_FORM],
  ])('is refused, before anything is signed, when it gives %s', async (_name, over, error) => {
    const { acme, agent } = await world();
    const { signer, signed } = counting(acme.signer);
    await expect(issueAgentDeployment({ agent: agent.did, workload: WORKLOAD, ...over }, signer, { now: () => T0 })).rejects.toThrow(error);
    expect(signed()).toBe(0);
  });

  it('is refused, before anything is signed, when a status message names a member __proto__, as JSON can', async () => {
    const { acme, agent } = await world();
    const { signer, signed } = counting(acme.signer);
    const status = [messaging(JSON.parse('{"__proto__":{"status":"0x1"}}') as Record<string, unknown>)];
    await expect(issueAgentDeployment({ agent: agent.did, workload: WORKLOAD, status }, signer, { now: () => T0 })).rejects.toThrow(TypeError);
    expect(signed()).toBe(0);
  });

  it('is refused once signed, and never handed back, when only its proof, under a key named heavier than any credential is, is what no verifier reads', async () => {
    const { acme, agent } = await world();
    const { signer, signed } = counting({ ...acme.signer, kid: `${acme.did}#${'k'.repeat(MAX_DOCUMENT_WEIGHT)}` });
    await expect(issueAgentDeployment({ agent: agent.did, workload: WORKLOAD }, signer, { now: () => T0 })).rejects.toThrow(TOO_HEAVY);
    expect(signed()).toBe(1);
  });

  it('is refused before anything is signed when its proof would name a key that holds half a surrogate pair, which has no canonical form', async () => {
    const { acme, agent } = await world();
    const { signer, signed } = counting({ ...acme.signer, kid: `${acme.did}#k${HALF_A_PAIR}` });
    await expect(issueAgentDeployment({ agent: agent.did, workload: WORKLOAD }, signer, { now: () => T0 })).rejects.toThrow(TypeError);
    expect(signed()).toBe(0);
  });

  it('makes the heaviest credential its verifier takes, and refuses one a character heavier', async () => {
    const { options, deploy } = await world();
    const issuedWith = (length: number) => deploy({ id: `urn:x:${'a'.repeat(length)}` }).then((credential) => credential, (error: unknown) => error);
    // The longest id issued: one character more is refused, whatever its proof weighs.
    let low = 1;
    let high = MAX_DOCUMENT_WEIGHT;
    while (low < high) {
      const middle = Math.ceil((low + high) / 2);
      if ((await issuedWith(middle)) instanceof Error) high = middle - 1;
      else low = middle;
    }
    expect(MAX_DOCUMENT_WEIGHT - low).toBeLessThan(2000);
    expect(await verifyAgentDeployment(await issuedWith(low), options)).toMatchObject({ ok: true });
    expect(await issuedWith(low + 1)).toEqual(TOO_HEAVY);
  });

  it('hands back the credential as its verifier reads it: data alone, and nothing JSON does not carry', async () => {
    const { deploy } = await world();
    const list = Object.assign([1, 'two'], { beside: true });
    const credential = await deploy({ status: [messaging({ more: list })] });
    const more: unknown = (credential.credentialStatus?.[0]?.statusMessage?.[0] as Record<string, unknown>).more;
    expect(more).toStrictEqual([1, 'two']);
    expect(more).not.toBe(list);
  });
});
