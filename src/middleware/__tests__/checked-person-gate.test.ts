/**
 * The delegation gate of a tool for checked people only: what a call must bring beside the grant, what
 * the tool, the operator and the audit record are told, and how a grant the server kept stays held to
 * the credential that was shown with it.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuditTrailService } from '../../audit/service.js';
import { ed25519SignerFromJwk } from '../../card/index.js';
import { checkedPerson, makeShowing } from '../../checked-person/index.js';
import { checkedIdentity, issuerAt } from '../../checked-person/__tests__/helpers/showings.js';
import { delegationRecord, signedCredential, signedJwt } from '../../__tests__/utils/delegation-credentials.js';
import { signedStatusList, listSignerOf } from '../../__tests__/utils/adopter-issuers.js';
import { logger } from '../../logging/index.js';
import { ed25519SigningKey } from '../../proof/signing-key.js';
import type { AgentIdentity, FetchProvider } from '../../providers/base.js';
import { MemoryGrantStore } from '../../providers/grant-store.js';
import { approve, ASKS, aWorld, CHECK_LIST, GRANT_LIST, ISSUER, PERSON, requestIn, SCOPE, SHOP, shopOf, TOOL, WALLET, type Given, type Shop, type World } from './helpers/checked-person-shop.js';
import { anAgent } from './helpers/entry-notes.js';

let world: World;
beforeAll(async () => { world = await aWorld(); });
beforeEach(() => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  vi.spyOn(logger, 'error').mockImplementation(() => undefined);
});
afterEach(() => vi.restoreAllMocks());

const DAY = 86_400_000;
const CHECKED_AT = new Date(Math.floor(Date.now() / DAY) * DAY - 30 * DAY).toISOString();
/** What the tool is told of the person every case shows, unless it changes the credential. */
const SHOWN = { type: 'KYCCredential', issuer: ISSUER, level: 'IAL2', issued: CHECKED_AT };
const CHECKED = { members: { validFrom: CHECKED_AT } };
/** What the wallet gives for a request the shop signs just now. */
const given = async (shop: Shop, changes: Parameters<typeof approve>[2] = CHECKED): Promise<Given> => approve(world, requestIn(await shop.ask()), changes);
/** The code of each line the operator is told of a refusal. */
const codes = (): unknown[] => vi.mocked(logger.warn).mock.calls.flatMap(([, more]) => (more as { code?: string } | undefined)?.code ?? []);
const REFUSED = { error: 'attestation_required', reason: expect.stringMatching(/KYCCredential.*IAL2.*did:web:checks\.example/) };

describe('a call that brings a grant and what the person showed', () => {
  it.each(['vc-claim', 'payload'] as const)('runs the tool, which is told the kind, the issuer, the level and the date, for a credential in the form %s', async (form) => {
    const shop = await shopOf(world);
    expect(await shop.bring(await given(shop, { ...CHECKED, form }))).toBe('ran');
    expect(shop.ran[0]!.context?.principal).toMatchObject({ agentDid: world.agent.did, responsibleParty: PERSON, attestations: [SHOWN] });
  });

  it('hands the tool nothing more of the person: not the showing either', async () => {
    const shop = await shopOf(world);
    const made = await given(shop);
    await shop.bring(made);
    const { context } = shop.ran[0]!;
    expect(context?.requestMeta).toHaveProperty(['org.kya-os/delegation-credential']);
    expect(JSON.stringify(context)).not.toContain(made.showing);
    expect(Object.keys(context!.principal!.attestations![0]!).sort()).toEqual(['issued', 'issuer', 'level', 'type']);
  });

  it('is held to what it asks at each call', async () => {
    const shop = await shopOf(world);
    const made = await given(shop);
    expect(await shop.bring(made)).toBe('ran');
    shop.set(CHECK_LIST, 'revoked');
    expect(await shop.bring(made)).toMatchObject(REFUSED);
    expect(shop.ran).toHaveLength(1);
    expect(codes()).toContain('attestation_revoked');
  });

  it('is refused as unchecked where the list of the credential cannot be read just now, in no words but ours', async () => {
    const shop = await shopOf(world);
    const made = await given(shop);
    shop.set(CHECK_LIST, 'fails');
    const answer = await shop.bring(made);
    expect(answer).toMatchObject({ error: 'attestation_required', unchecked: true });
    expect(JSON.stringify(answer)).not.toContain('10.1.2.3');
    shop.set(CHECK_LIST, 'good');
    expect(await shop.bring(made)).toBe('ran');
  });

  it('needs no session: the request was signed by one instance, and another takes the answer', async () => {
    const made = await given(await shopOf(world));
    expect(await (await shopOf(world)).bring(made)).toBe('ran');
  });
});

describe("a showing signed by the wallet's own signer, which hands out no key", () => {
  /** The person, their showing signed by `key` alone. */
  const signedWith = (key: AgentIdentity) => ({
    did: PERSON,
    sign: async (data: Uint8Array) => new Uint8Array(await crypto.subtle.sign('Ed25519', await ed25519SigningKey(key.privateKey), new Uint8Array(data))),
  });

  it("runs the tool as one signed with the key does, where it signs with the person's #presentation key", async () => {
    const shop = await shopOf(world);
    expect(await shop.bring(await given(shop, { ...CHECKED, shownBy: signedWith(world.person.presentation) }))).toBe('ran');
    expect(shop.ran[0]!.context?.principal).toMatchObject({ responsibleParty: PERSON, attestations: [SHOWN] });
  });

  it('is refused where it signs with another key', async () => {
    const shop = await shopOf(world);
    expect(await shop.bring(await given(shop, { ...CHECKED, shownBy: signedWith(world.person.key) }))).toMatchObject(REFUSED);
    expect(codes()).toContain('invalid_proof');
    expect(shop.ran).toEqual([]);
  });
});

describe('a call that is refused', () => {
  /** Why each is refused, and the code in the log. */
  const CASES: readonly [what: string, code: string, made: (shop: Shop) => Promise<Given>][] = [
    ['with no showing', 'attestation_required', async (shop) => ({ ...(await given(shop)), showing: undefined })],
    ['with the showing of another grant', 'invalid_proof', async (shop) => ({ ...(await given(shop)), showing: (await given(shop)).showing })],
    ['with a showing changed by one letter', 'attestation_required', async (shop) => {
      const made = await given(shop);
      const at = made.showing!.length - 30;
      return { ...made, showing: `${made.showing!.slice(0, at)}${made.showing![at] === 'A' ? 'B' : 'A'}${made.showing!.slice(at + 1)}` };
    }],
    ['with a check of a lower level', 'attestation_required', (shop) => given(shop, { level: 'IAL1' })],
    ['with a check by an issuer it does not name', 'untrusted_issuer', async (shop) => given(shop, { credential: checkedIdentity(issuerAt('did:web:other.example').issuer, PERSON) })],
    ['with the check of another person', 'attestation_subject_mismatch', async (shop) => given(shop, { credential: checkedIdentity(world.issuer.issuer, 'did:web:wallet.example:u:other') })],
  ];

  it.each(CASES)('%s, and the tool does not run', async (_what, code, made) => {
    const shop = await shopOf(world);
    const answer = await shop.bring(await made(shop));
    expect(answer).toMatchObject(REFUSED);
    expect(answer).not.toHaveProperty('unchecked');
    expect(codes()).toContain(code);
    expect(shop.ran).toEqual([]);
  });

  it('at another server, though that one asks the same', async () => {
    const elsewhere = await aWorld();
    const [shop, other] = [await shopOf(world), await shopOf(elsewhere)];
    const [here, there] = [await given(shop), await approve({ ...elsewhere, person: world.person, wallet: world.wallet, issuer: world.issuer }, requestIn(await other.ask()))];
    expect(await shop.bring({ ...here, showing: there.showing })).toMatchObject(REFUSED);
  });

  it('for its scope before it is asked what it shows', async () => {
    const shop = await shopOf(world);
    const made = await given(shop, { ...CHECKED, scopes: ['medicine:list'] });
    expect(await shop.bring({ ...made, showing: undefined })).toMatchObject({ error: 'insufficient_scope' });
  });
});

describe('a tool that asks for nothing', () => {
  it('runs with what was shown to another, reads none of it and is told nothing of it', async () => {
    const shop = await shopOf(world, { tools: { [TOOL]: { attestations: checkedPerson(ASKS) }, repeat_order: {} } });
    const made = await given(shop);
    shop.read.length = 0;
    expect(await shop.bring(made, 'repeat_order')).toBe('ran');
    expect(shop.ran[0]!.context?.principal).not.toHaveProperty('attestations');
    expect(shop.read).not.toContain(ISSUER);
    expect(shop.read).not.toContain(CHECK_LIST);
  });
});

describe('the person a showing is by', () => {
  it('is the root of the chain, whoever signed the grant the agent holds', async () => {
    const device = await anAgent();
    const constraints = { scopes: [SCOPE], notAfter: Math.floor(Date.now() / 1000) + 3600, audience: SHOP };
    const parent = await signedCredential(world.person.key, { record: delegationRecord(PERSON, { id: 'del-device', subjectDid: device.did, constraints }) });
    const jwt = await signedJwt(device.key, {
      record: delegationRecord(device.did, { id: 'del-agent', parentId: 'del-device', subjectDid: world.agent.did, constraints }),
      kid: device.key.kid,
      edit: (json) => JSON.stringify({ ...(JSON.parse(json) as object), aud: SHOP }),
    });
    const shop = await shopOf(world, { delegation: { trustedRootIssuers: [PERSON], resolveDelegationChain: async () => [parent] } });
    const showing = await makeShowing({
      request: requestIn(await shop.ask()), grant: jwt, person: { did: PERSON, privateKey: world.person.presentation.privateKey },
      credentials: { KYCCredential: checkedIdentity(world.issuer.issuer, PERSON) },
    });
    expect(await shop.bring({ grant: { jwt } as Given['grant'], showing })).toBe('ran');
    expect(shop.ran[0]!.context?.principal).toMatchObject({ responsibleParty: PERSON, attestations: [{ issuer: ISSUER }] });
  });
});

describe('a grant the server kept', () => {
  /** A shop that keeps grants in `grantStore`, which its instances share. */
  const keeping = (grantStore: MemoryGrantStore, tools?: Parameters<typeof shopOf>[1]) =>
    shopOf(world, { ...tools, config: { grantStore }, delegation: { holderBinding: 'enforce' } });
  const TWO = { tools: { [TOOL]: { attestations: checkedPerson(ASKS) }, repeat_order: {} } };

  it('keeps what was shown, so the next call brings neither, at another instance too', async () => {
    const store = new MemoryGrantStore();
    const shop = await keeping(store);
    expect(await shop.bring(await given(shop))).toBe('ran');
    const after = await keeping(store);
    expect(await after.ask()).toBe('ran');
    expect(after.ran[0]!.context?.principal).toMatchObject({ agentDid: world.agent.did, attestations: [SHOWN] });
  });

  it('has the person asked again once the credential is withdrawn, though the grant stands', async () => {
    const shop = await keeping(new MemoryGrantStore());
    await shop.bring(await given(shop));
    shop.set(CHECK_LIST, 'revoked');
    const answer = await shop.ask();
    expect(requestIn(answer).attestations).toHaveLength(1);
    expect(answer).not.toHaveProperty('unchecked');
  });

  it('is said to be unchecked where the list of the credential cannot be read just now', async () => {
    const shop = await keeping(new MemoryGrantStore());
    const made = await given(shop);
    await shop.bring(made);
    shop.set(CHECK_LIST, 'fails');
    const brought = await shop.bring(made);
    expect(await shop.ask()).toMatchObject({ error: 'needs_authorization', unchecked: true, reason: (brought as { reason: string }).reason });
    expect(codes()).toContain('status_unavailable');
  });

  it('opens no tool that asks where it was kept with nothing shown, and still opens the others', async () => {
    const shop = await keeping(new MemoryGrantStore(), TWO);
    const { grant, entryNote } = await given(shop);
    expect(await shop.bring({ grant, entryNote }, 'repeat_order')).toBe('ran');
    expect(await shop.ask('repeat_order')).toBe('ran');
    expect(requestIn(await shop.ask()).attestations).toHaveLength(1);
  });

  it('keeps what was shown beside a call of a tool that asks for nothing, for the one that does', async () => {
    const shop = await keeping(new MemoryGrantStore(), TWO);
    expect(await shop.bring(await given(shop), 'repeat_order')).toBe('ran');
    expect(await shop.ask()).toBe('ran');
  });

  it('keeps nothing that has not the form of a showing', async () => {
    const store = new MemoryGrantStore();
    const bind = vi.spyOn(store, 'bind');
    const shop = await keeping(store, TWO);
    const made = await given(shop);
    for (const showing of ['x'.repeat(100_000), 'a.b.c']) await shop.bring({ ...made, showing }, 'repeat_order');
    expect(bind.mock.calls.map(([grant]) => 'showing' in grant)).toEqual([false, false]);
  });
});

describe('the status list of a credential shown, as the gate reads it itself', () => {
  it('refuses the credential at the first call after its list says it is withdrawn', async () => {
    const { issuer } = world.issuer;
    const signer = { did: ISSUER, signer: await ed25519SignerFromJwk({ did: ISSUER, kid: issuer.method, privateJwk: issuer.privateJwk }) };
    const wallet = { did: WALLET, signer: await listSignerOf(world.wallet.key) };
    let revoked: readonly number[] = [];
    const fetchProvider = {
      fetch: async (url: string) => {
        const list = url === CHECK_LIST ? await signedStatusList(signer, url, revoked) : url === GRANT_LIST ? await signedStatusList(wallet, url) : undefined;
        return list === undefined ? new Response('', { status: 404 }) : new Response(JSON.stringify(list), { headers: { 'content-type': 'application/vc+ld+json' } });
      },
    } as unknown as FetchProvider;
    const shop = await shopOf(world, { delegation: { statusListResolver: undefined, fetchProvider } });
    const made = await given(shop);
    expect(await shop.bring(made)).toBe('ran');
    revoked = [7];
    expect(await shop.bring(made)).toMatchObject(REFUSED);
    expect(codes()).toContain('attestation_revoked');
  });
});

describe('the audit record of a call by a checked person', () => {
  it('holds what the tool was told, for a grant that was brought and for one that was kept', async () => {
    const recorded: { eventType: string; authorization?: Record<string, unknown> }[] = [];
    const record: AuditTrailService['record'] = async (event) => {
      recorded.push(event as never);
      return { status: 'pending', event: event as never };
    };
    const shop = await shopOf(world, { config: { grantStore: new MemoryGrantStore(), audit: { record } }, delegation: { holderBinding: 'enforce' } });
    await shop.bring(await given(shop));
    await shop.ask();
    const allowed = recorded.filter(({ authorization }) => authorization?.decision === 'allowed');
    expect(allowed.map(({ eventType }) => eventType)).toEqual(expect.arrayContaining(['delegation.verified', 'authorization.approved', 'grant.used']));
    for (const { authorization } of allowed) expect(authorization!.attestations).toEqual([SHOWN]);
  });
});
