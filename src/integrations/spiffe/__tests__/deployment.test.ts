import { describe, expect, it, vi } from 'vitest';
import {
  KYA_OS_DEPLOYMENT_META_KEY,
  MAX_STATUS_ENTRIES,
  documentDigest,
  verifyAgentDeployment,
  type AgentDeploymentCredential,
  type AgentDeploymentVerifyOptions,
  type DeploymentExpectation,
  type DeploymentTrust,
  type StatusEntry,
} from '../index.js';
import { createTestIdentity, testDidResolver } from '../testing.js';
import { CRITIC_WORKLOAD, PATH, T0, WORKLOAD, resigned, resignedWithProof, world } from './helpers/deployment.js';
import { coded, type RefusalCode } from '../../../utils/refusal.js';

const entry = (statusPurpose: StatusEntry['statusPurpose'], list: string, statusListIndex = '7'): StatusEntry => ({
  type: 'BitstringStatusListEntry',
  statusPurpose,
  statusListIndex,
  statusListCredential: `https://acme.example/status/${list}`,
});
const entries = (count: number): StatusEntry[] =>
  Array.from({ length: count }, (_, index) => entry('revocation', `list-${index}`, String(index)));

describe('the agent deployment credential', () => {
  it('states agent, workload and accountable entity under the entity signature', async () => {
    const { agent, acme, options, deploy } = await world();
    const status = [entry('suspension', 'deployments-suspended'), entry('revocation', 'deployments-revoked')];
    const credential = await deploy({ validUntil: T0 + 86_400_000, status });
    expect(credential).toMatchObject({
      issuer: acme.did,
      credentialSubject: { id: agent.did, workload: { spiffeId: WORKLOAD } },
      credentialStatus: status,
    });
    expect(await verifyAgentDeployment(credential, { ...options, expect: { responsibleParty: acme.did } })).toEqual({
      ok: true,
      deployment: {
        id: credential.id,
        issuer: acme.did,
        agent: agent.did,
        workload: { id: WORKLOAD, trustDomain: 'prod.example', path: PATH },
        validUntil: T0 + 86_400_000,
        responsibleParty: acme.did,
        status,
        registration: [],
        digest: await documentDigest(credential),
      },
    });
  });

  it('says where the agent lifecycle is recorded, beside where the deployment lifecycle is', async () => {
    const { acme, options, deploy } = await world();
    const status = [entry('suspension', 'deployments-suspended'), entry('revocation', 'deployments-revoked')];
    const registration = [entry('suspension', 'agents-suspended', '41'), entry('revocation', 'agents-retired', '41')];
    const credential = await deploy({ status, registration });
    expect(credential.credentialSubject.registration).toEqual({ status: registration });
    expect(credential.credentialStatus).toEqual(status);
    // A verifier reads each lifecycle from its own entries, and neither from the other's: the agent's
    // from what its Responsible Party, named, signed.
    expect(await verifyAgentDeployment(credential, { ...options, expect: { responsibleParty: acme.did } })).toMatchObject({ ok: true, deployment: { status, registration } });
  });

  it('gives every deployment of one agent the same registration entries, whatever workload it names', async () => {
    const { acme, options, deploy } = await world();
    const registration = [entry('revocation', 'agents-retired', '41')];
    const named = { ...options, expect: { responsibleParty: acme.did } };
    const planner = await verifyAgentDeployment(await deploy({ registration }), named);
    const batch = await verifyAgentDeployment(await deploy({ registration, workload: 'spiffe://prod.example/ns/batch/sa/planner' }), named);
    expect(planner).toMatchObject({ ok: true, deployment: { registration } });
    expect(batch).toMatchObject({ ok: true, deployment: { registration } });
  });

  it('names no registration when it is given none, and a verifier reads none', async () => {
    const { acme, options, deploy } = await world();
    for (const credential of [await deploy(), await deploy({ registration: [] })]) {
      expect(credential.credentialSubject).not.toHaveProperty('registration');
      expect(await verifyAgentDeployment(credential, { ...options, expect: { responsibleParty: acme.did } })).toMatchObject({ ok: true, deployment: { registration: [] } });
    }
  });

  it('leaves the status member out when it is given no entries', async () => {
    const { options, deploy } = await world();
    const credential = await deploy({ status: [] });
    expect(credential).not.toHaveProperty('credentialStatus');
    expect(await verifyAgentDeployment(credential, options)).toMatchObject({ ok: true, deployment: { status: [] } });
  });

  it('states no end when it is given none', async () => {
    const { options, deploy } = await world();
    const credential = await deploy();
    expect(credential).not.toHaveProperty('validUntil');
    const result = await verifyAgentDeployment(credential, options);
    expect(result.ok && 'validUntil' in result.deployment).toBe(false);
  });

  it('refuses one whose workload, agent, dates or status entries were changed after signing', async () => {
    const { options, deploy } = await world();
    const other = await createTestIdentity();
    const credential = await deploy({
      status: [entry('revocation', 'deployments-revoked')],
      registration: [entry('revocation', 'agents-retired', '41')],
    });
    const edits: Array<(c: Record<string, any>) => void> = [
      (c) => (c.credentialSubject.workload.spiffeId = 'spiffe://prod.example/ns/agents/sa/admin'),
      (c) => (c.credentialSubject.id = other.did),
      (c) => (c.validFrom = new Date(T0 - 1000).toISOString()),
      (c) => (c.validUntil = new Date(T0 + 1000).toISOString()),
      (c) => (c.id = 'urn:uuid:another'),
      (c) => (c.credentialStatus = []),
      (c) => delete c.credentialStatus,
      (c) => (c.credentialStatus[0].statusListIndex = '8'),
      // Where the agent's lifecycle is read is the entity's to say, and nobody else's to move.
      (c) => (c.credentialSubject.registration.status[0].statusListCredential = 'https://other.example/status/all-clear'),
      (c) => (c.credentialSubject.registration.status[0].statusListIndex = '42'),
      (c) => delete c.credentialSubject.registration,
      // The proof covers every member the document has, named by a schema or not.
      (c) => (c.note = 'added on the way'),
    ];
    for (const edit of edits) {
      const tampered = structuredClone(credential) as Record<string, any>;
      edit(tampered);
      expect(await verifyAgentDeployment(tampered, options)).toEqual({ ok: false, reason: 'signature', ...coded('invalid_proof') });
    }
  });

  it('refuses a proof that does not state the @context its configuration signed, the shape 1.22.0 to 1.25.0 wrote for a delegation, as a bad signature', async () => {
    const { acme, options, deploy } = await world();
    const credential = await deploy();
    // What the package issues, with the proof's @context taken out: its signature is over a configuration that held it.
    const { '@context': _context, ...legacy } = credential.proof as Record<string, unknown>;
    expect(await verifyAgentDeployment({ ...credential, proof: legacy }, options)).toEqual({ ok: false, reason: 'signature', ...coded('invalid_proof') });
    // A proof whose configuration held no @context, as VC-DI-EDDSA §3.3.2 reads one that states none, verifies.
    const bare = await resignedWithProof(credential, acme.signer, { '@context': undefined });
    expect((bare.proof as Record<string, unknown>)['@context']).toBeUndefined();
    expect((await verifyAgentDeployment(bare, options)).ok).toBe(true);
  });

  it('refuses a proof made for another purpose than assertionMethod as key_not_authorized, before its issuer is resolved', async () => {
    const { acme, options, deploy } = await world();
    const resolve = vi.fn(options.didResolver.resolve);
    const credential = await resignedWithProof(await deploy(), acme.signer, { proofPurpose: 'authentication' });
    expect(await verifyAgentDeployment(credential, { ...options, didResolver: { resolve } })).toEqual({ ok: false, reason: 'signature', ...coded('key_not_authorized') });
    expect(resolve).not.toHaveBeenCalled();
  });

  it('refuses one signed by a party that is not its issuer', async () => {
    const { acme, options, deploy } = await world();
    const mallory = await createTestIdentity();
    // Mallory's signature, Acme's name: the verification method does not belong to the issuer.
    const renamed = { ...(await deploy({}, mallory.signer)), issuer: acme.did };
    expect(await verifyAgentDeployment(renamed, options)).toEqual({ ok: false, reason: 'signature', ...coded('key_not_authorized') });
  });

  it('holds to its validity window', async () => {
    const { options, deploy, advance } = await world();
    const credential = await deploy({ validFrom: T0 + 60_000, validUntil: T0 + 120_000 });
    const verify = () => verifyAgentDeployment(credential, options);
    expect(await verify()).toEqual({ ok: false, reason: 'not-yet-valid', ...coded('deployment_not_yet_valid') });
    advance(90);
    expect((await verify()).ok).toBe(true);
    advance(40);
    expect(await verify()).toEqual({ ok: false, reason: 'expired', ...coded('deployment_expired') });
  });

  it("holds to its proof's expires, when that is the earliest end it states, and gives that end as the deployment's", async () => {
    const { acme, options, deploy, advance } = await world();
    const iso = (ms: number): string => new Date(ms).toISOString();
    // The proof ends a minute in, before the credential's own end two minutes in.
    const sooner = await resignedWithProof(await deploy({ validUntil: T0 + 120_000 }), acme.signer, { expires: iso(T0 + 60_000) });
    // The proof ends three minutes in, after the credential's own end.
    const later = await resignedWithProof(await deploy({ validUntil: T0 + 120_000 }), acme.signer, { expires: iso(T0 + 180_000) });
    // The credential states no end, and its proof does.
    const only = await resignedWithProof(await deploy(), acme.signer, { expires: iso(T0 + 60_000) });
    expect(await verifyAgentDeployment(sooner, options)).toMatchObject({ ok: true, deployment: { validUntil: T0 + 60_000 } });
    expect(await verifyAgentDeployment(later, options)).toMatchObject({ ok: true, deployment: { validUntil: T0 + 120_000 } });
    expect(await verifyAgentDeployment(only, options)).toMatchObject({ ok: true, deployment: { validUntil: T0 + 60_000 } });
    // Past the proof's end and the tolerance of 5 seconds, inside the credential's.
    advance(66);
    const expired = { ok: false, reason: 'expired', ...coded('deployment_expired') };
    expect(await verifyAgentDeployment(sooner, options)).toEqual(expired);
    expect(await verifyAgentDeployment(only, options)).toEqual(expired);
    expect((await verifyAgentDeployment(later, options)).ok).toBe(true);
  });

  it("reads its proof's expires to the millisecond before a finer fraction, and refuses one that is no date as malformed", async () => {
    const { acme, options, deploy } = await world();
    const at = { ...options, clockToleranceSec: 0 };
    // T0 is 09:00:00.000: a proof that ends half a millisecond before it has ended.
    const fine = await resignedWithProof(await deploy(), acme.signer, { expires: '2026-11-12T08:59:59.9995Z' });
    expect(await verifyAgentDeployment(fine, at)).toEqual({ ok: false, reason: 'expired', ...coded('deployment_expired') });
    for (const expires of ['tomorrow', 1_763_000_000, '2026-11-12', '2026-11-12T09:01:00']) {
      const undated = await resignedWithProof(await deploy(), acme.signer, { expires });
      expect(await verifyAgentDeployment(undated, at)).toEqual({ ok: false, reason: 'malformed', ...coded('deployment_malformed') });
    }
  });

  it.each<[string, (c: Record<string, any>) => void]>([
    ['a workload that is a trust domain', (c) => (c.credentialSubject.workload.spiffeId = 'spiffe://prod.example')],
    ['a workload that is not a SPIFFE ID', (c) => (c.credentialSubject.workload.spiffeId = 'https://prod.example/ns/agents/sa/planner')],
    ['an agent that is not a DID', (c) => (c.credentialSubject.id = 'planner')],
    ['another credential type', (c) => (c.type = ['VerifiableCredential', 'DelegationCredential'])],
    ['an extra type', (c) => c.type.push('Other')],
    ['another vocabulary', (c) => (c['@context'] = ['https://www.w3.org/ns/credentials/v2'])],
    ['a date that is not RFC 3339', (c) => (c.validFrom = '12 Nov 2026')],
    ['an end that is not a date', (c) => (c.validUntil = T0 + 1000)],
    ['an unknown status purpose', (c) => (c.credentialStatus = [{ ...entry('revocation', 'x'), statusPurpose: 'message' }])],
    ['more status entries than an issuer has purposes for', (c) => (c.credentialStatus = entries(MAX_STATUS_ENTRIES + 1))],
    ['a registration that names no status entry', (c) => (c.credentialSubject.registration = { status: [] })],
    ['a registration with no status member', (c) => (c.credentialSubject.registration = {})],
    ['a registration that is a list of entries', (c) => (c.credentialSubject.registration = entries(1))],
    ['a registration with more entries than a registrar has purposes for', (c) => (c.credentialSubject.registration = { status: entries(MAX_STATUS_ENTRIES + 1) })],
    ['a registration entry with an unknown purpose', (c) => (c.credentialSubject.registration = { status: [{ ...entry('revocation', 'x'), statusPurpose: 'message' }] })],
    ['a registration entry that is not at an index', (c) => (c.credentialSubject.registration = { status: [{ ...entry('revocation', 'x'), statusListIndex: '-1' }] })],
  ])('refuses %s as malformed, though the accountable entity signed it', async (_name, change) => {
    const { acme, options, deploy } = await world();
    const signed = await resigned(await deploy(), acme.signer, change);
    expect(await verifyAgentDeployment(signed, options)).toEqual({ ok: false, reason: 'malformed', ...coded('deployment_malformed') });
  });

  it.each<[string, unknown]>([
    ['nothing', undefined],
    ['null', null],
    ['text', 'a deployment credential'],
    ['a number', 42],
    ['a list', []],
    ['an empty object', {}],
  ])('refuses %s as malformed, and nothing about it throws', async (_name, credential) => {
    const { options } = await world();
    expect(await verifyAgentDeployment(credential, options)).toEqual({ ok: false, reason: 'malformed', ...coded('deployment_malformed') });
  });

  it('refuses one with no proof, or with an issuer that is not a DID, as malformed', async () => {
    const { options, deploy } = await world();
    const { proof: _proof, ...unsigned } = await deploy();
    expect(await verifyAgentDeployment(unsigned, options)).toEqual({ ok: false, reason: 'malformed', ...coded('deployment_malformed') });
    expect(await verifyAgentDeployment({ ...(await deploy()), issuer: 'https://acme.example' }, options)).toEqual({ ok: false, reason: 'malformed', ...coded('deployment_malformed') });
  });

  it('carries as many status entries, and as many registration entries, as a credential may, and no more', async () => {
    // One for each purpose an issuer may exercise, with room.
    expect(MAX_STATUS_ENTRIES).toBe(8);
    const { acme, options, deploy } = await world();
    const most = await deploy({ status: entries(MAX_STATUS_ENTRIES), registration: entries(MAX_STATUS_ENTRIES) });
    expect(await verifyAgentDeployment(most, { ...options, expect: { responsibleParty: acme.did } })).toMatchObject({
      ok: true,
      deployment: { status: entries(MAX_STATUS_ENTRIES), registration: entries(MAX_STATUS_ENTRIES) },
    });
    await expect(deploy({ status: entries(MAX_STATUS_ENTRIES + 1) })).rejects.toThrow();
    await expect(deploy({ registration: entries(MAX_STATUS_ENTRIES + 1) })).rejects.toThrow();
  });

  it('refuses to issue for something that is not a workload', async () => {
    const { deploy } = await world();
    await expect(deploy({ workload: 'https://prod.example/a' })).rejects.toThrow();
    await expect(deploy({ workload: 'spiffe://prod.example' })).rejects.toThrow();
  });

  it('rides on a request under one `_meta` key', () => {
    expect(KYA_OS_DEPLOYMENT_META_KEY).toBe('org.kya-os/deployment');
  });
});

describe('whose word is taken about a trust domain', () => {
  it('refuses a deployment whose issuer the relying party does not accept for the workload trust domain, though the signature holds', async () => {
    const { acme, now, deploy } = await world();
    // Anyone can sign a statement that their agent runs as some workload.
    const mallory = await createTestIdentity('did:web:mallory.example');
    const didResolver = testDidResolver(acme, mallory);
    const credential = await deploy({}, mallory.signer);
    const accepts = (...entities: string[]): AgentDeploymentVerifyOptions => ({ didResolver, accepted: () => entities, now });
    expect(await verifyAgentDeployment(credential, accepts(acme.did))).toEqual({ ok: false, reason: 'responsible-party', ...coded('untrusted_issuer') });
    // The same credential is good to a relying party that does accept its issuer.
    expect((await verifyAgentDeployment(credential, accepts(acme.did, mallory.did))).ok).toBe(true);
  });

  it('asks who is accepted for the trust domain of the workload the credential names', async () => {
    const { options, deploy } = await world();
    const accepted = vi.fn(options.accepted);
    expect((await verifyAgentDeployment(await deploy(), { ...options, accepted })).ok).toBe(true);
    expect(accepted).toHaveBeenCalledTimes(1);
    expect(accepted).toHaveBeenCalledWith('prod.example');
  });

  it('does not take an entity accepted for one trust domain at its word about another', async () => {
    const { options, deploy } = await world();
    const accepted = vi.fn(options.accepted);
    const elsewhere = await deploy({ workload: 'spiffe://staging.example/ns/agents/sa/planner' });
    expect(await verifyAgentDeployment(elsewhere, { ...options, accepted })).toEqual({ ok: false, reason: 'responsible-party', ...coded('untrusted_issuer') });
    expect(accepted).toHaveBeenCalledWith('staging.example');
    // A trust domain is a whole name: one inside another is another.
    const inside = await deploy({ workload: 'spiffe://eu.prod.example/ns/agents/sa/planner' });
    expect(await verifyAgentDeployment(inside, options)).toEqual({ ok: false, reason: 'responsible-party', ...coded('untrusted_issuer') });
  });

  it.each<[string, (did: string) => unknown]>([
    ['names no entity for the trust domain', () => undefined],
    ['names none in an empty list', () => []],
    ['names other entities', () => ['did:web:other.example', 'did:web:acme.example.evil']],
    ['answers null', () => null],
  ])('refuses a deployment when the relying party %s, and resolves no DID for it', async (_name, answer) => {
    const { acme, options, deploy } = await world();
    const resolve = vi.fn(options.didResolver.resolve);
    const accepted = (() => answer(acme.did)) as unknown as DeploymentTrust;
    expect(await verifyAgentDeployment(await deploy(), { ...options, didResolver: { resolve }, accepted })).toEqual({
      ok: false,
      reason: 'responsible-party',
      ...coded('untrusted_issuer'),
    });
    expect(resolve).not.toHaveBeenCalled();
  });

  // A lookup that cannot say whom it accepts has not said the issuer is not accepted: it has failed.
  it.each<[string, (did: string) => unknown]>([
    ['names the entity in text and not in a list', (did) => did],
    ['names the entity inside a longer text', (did) => `${did} did:web:other.example`],
    ['answers with a set', (did) => new Set([did])],
    ['answers with something that only says it includes the entity', () => ({ includes: () => true })],
    ['answers later, with a promise', (did) => Promise.resolve([did])],
    ['answers yes', () => true],
    ['cannot read whom it accepts', () => {
      throw new Error('trust store unavailable');
    }],
  ])('refuses a deployment as unavailable when the relying party %s, and resolves no DID for it', async (_name, answer) => {
    const { acme, options, deploy } = await world();
    const resolve = vi.fn(options.didResolver.resolve);
    const accepted = (() => answer(acme.did)) as unknown as DeploymentTrust;
    expect(await verifyAgentDeployment(await deploy(), { ...options, didResolver: { resolve }, accepted })).toEqual({
      ok: false,
      reason: 'unavailable',
      ...coded('runtime_error'),
    });
    expect(resolve).not.toHaveBeenCalled();
  });

  it('accepts any of the entities named for a trust domain', async () => {
    const { acme, now, deploy } = await world();
    const globex = await createTestIdentity('did:web:globex.example');
    const options: AgentDeploymentVerifyOptions = {
      didResolver: testDidResolver(acme, globex),
      accepted: () => Object.freeze(['did:web:initech.example', globex.did, acme.did]),
      now,
    };
    expect(await verifyAgentDeployment(await deploy(), options)).toMatchObject({ ok: true, deployment: { issuer: acme.did } });
    expect(await verifyAgentDeployment(await deploy({}, globex.signer), options)).toMatchObject({
      ok: true,
      deployment: { issuer: globex.did },
    });
  });
});

describe('what the caller already knows', () => {
  it('accepts a credential that agrees with everything it is given', async () => {
    const { agent, acme, options, deploy } = await world();
    const credential = await deploy();
    const expected: DeploymentExpectation = { agent: agent.did, workload: WORKLOAD, responsibleParty: acme.did };
    expect((await verifyAgentDeployment(credential, { ...options, expect: expected })).ok).toBe(true);
    // Each member given is compared, and one that is not given compares nothing.
    for (const one of [{ agent: agent.did }, { workload: WORKLOAD }, { responsibleParty: acme.did }, {}, { agent: undefined }]) {
      expect((await verifyAgentDeployment(credential, { ...options, expect: one })).ok).toBe(true);
    }
  });

  it.each<[string, DeploymentExpectation, string, RefusalCode]>([
    ['another agent', { agent: 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH' }, 'agent', 'deployment_mismatch'],
    ['another workload', { workload: CRITIC_WORKLOAD }, 'workload', 'deployment_mismatch'],
    ['the same workload spelt another way', { workload: `${WORKLOAD}/` }, 'workload', 'deployment_mismatch'],
    ['the trust domain alone', { workload: 'spiffe://prod.example' }, 'workload', 'deployment_mismatch'],
    ['another accountable entity', { responsibleParty: 'did:web:globex.example' }, 'responsible-party', 'untrusted_issuer'],
  ])('refuses a genuine credential when the caller knows of %s', async (_name, expected, reason, code) => {
    const { agent, acme, options, deploy } = await world();
    const all = { agent: agent.did, workload: WORKLOAD, responsibleParty: acme.did };
    expect(await verifyAgentDeployment(await deploy(), { ...options, expect: { ...all, ...expected } })).toEqual({ ok: false, reason, ...coded(code) });
  });

  it('says the first thing that is wrong: the document, whose word it is, the form of its proof, the window, what was expected, the Responsible Party it names, and only then its signature', async () => {
    const { acme, now, deploy, advance, accepted } = await world();
    const mallory = await createTestIdentity('did:web:mallory.example');
    const resolve = vi.fn(testDidResolver(acme, mallory).resolve);
    const options: AgentDeploymentVerifyOptions = { didResolver: { resolve }, accepted, now };
    const nothingExpected: DeploymentExpectation = {
      agent: 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH',
      workload: CRITIC_WORKLOAD,
      responsibleParty: 'did:web:globex.example',
    };
    const wrong = { ...options, expect: nothingExpected };
    const good = await deploy({ validUntil: T0 + 60_000 });
    const planted = await deploy({ validUntil: T0 + 60_000 }, mallory.signer);
    const edited = (credential: AgentDeploymentCredential, edit: (c: Record<string, any>) => void): Record<string, any> => {
      const copy = structuredClone(credential) as Record<string, any>;
      edit(copy);
      return copy;
    };
    // Its signature broken by the edit, its proof made for another purpose, past its end, and about another agent and workload.
    const forged = edited(good, (c) => (c.id = 'urn:uuid:another'));
    const misused = edited(forged, (c) => (c.proof.proofPurpose = 'authentication'));
    advance(120);
    // Everything is wrong with these, and each is refused for the first thing that is.
    expect(await verifyAgentDeployment(edited(planted, (c) => (c.type = ['VerifiableCredential'])), wrong)).toEqual({ ok: false, reason: 'malformed', ...coded('deployment_malformed') });
    expect(await verifyAgentDeployment(edited(planted, (c) => (c.id = 'urn:uuid:another')), wrong)).toEqual({ ok: false, reason: 'responsible-party', ...coded('untrusted_issuer') });
    expect(await verifyAgentDeployment(misused, wrong)).toEqual({ ok: false, reason: 'signature', ...coded('key_not_authorized') });
    expect(await verifyAgentDeployment(forged, wrong)).toEqual({ ok: false, reason: 'expired', ...coded('deployment_expired') });
    advance(-120);
    expect(await verifyAgentDeployment(forged, wrong)).toEqual({ ok: false, reason: 'agent', ...coded('deployment_mismatch') });
    expect(await verifyAgentDeployment(forged, { ...options, expect: { ...nothingExpected, agent: undefined } })).toEqual({ ok: false, reason: 'workload', ...coded('deployment_mismatch') });
    expect(await verifyAgentDeployment(forged, { ...options, expect: { responsibleParty: nothingExpected.responsibleParty } })).toEqual({
      ok: false,
      reason: 'responsible-party',
      ...coded('untrusted_issuer'),
    });
    // Nothing above needed the issuer's DID document, so none was fetched.
    expect(resolve).not.toHaveBeenCalled();
    expect(await verifyAgentDeployment(forged, options)).toEqual({ ok: false, reason: 'signature', ...coded('invalid_proof') });
    expect(resolve).toHaveBeenCalledTimes(1);
  });

  it('refuses a credential that breaks a rule on its face as that rule says, and fetches nothing for it, whatever the issuer\'s DID would answer', async () => {
    const { agent, options, deploy, advance } = await world();
    const resolve = vi.fn(() => Promise.reject(new Error('resolver unavailable')));
    const down = { ...options, didResolver: { resolve } };
    const ended = await deploy({ validUntil: T0 + 60_000 });
    const early = await deploy({ validFrom: T0 + 60_000 });
    const current = await deploy();
    advance(120);
    expect(await verifyAgentDeployment(ended, down)).toEqual({ ok: false, reason: 'expired', ...coded('deployment_expired') });
    advance(-120);
    expect(await verifyAgentDeployment(early, down)).toEqual({ ok: false, reason: 'not-yet-valid', ...coded('deployment_not_yet_valid') });
    expect(await verifyAgentDeployment(current, { ...down, expect: { agent: 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH' } })).toEqual({
      ok: false,
      reason: 'agent',
      ...coded('deployment_mismatch'),
    });
    expect(await verifyAgentDeployment(current, { ...down, expect: { agent: agent.did, workload: CRITIC_WORKLOAD } })).toEqual({
      ok: false,
      reason: 'workload',
      ...coded('deployment_mismatch'),
    });
    expect(resolve).not.toHaveBeenCalled();
    // A credential with nothing wrong on its face is the one whose issuer is resolved, and the resolver's failure says nothing against it.
    expect(await verifyAgentDeployment(current, down)).toEqual({ ok: false, reason: 'unavailable', ...coded('did_unavailable') });
    expect(resolve).toHaveBeenCalledTimes(1);
  });

  it('gives no transient code to a credential it found to break a rule whose code is not transient, though a lookup of whom it believes failed', async () => {
    const { options, deploy, advance } = await world();
    const resolve = vi.fn(options.didResolver.resolve);
    const failing = {
      ...options,
      didResolver: { resolve },
      accepted: () => {
        throw new Error('trust store unavailable');
      },
    };
    const ended = await deploy({ validUntil: T0 + 60_000 });
    const current = await deploy();
    advance(120);
    expect(await verifyAgentDeployment(ended, failing)).toEqual({ ok: false, reason: 'expired', ...coded('deployment_expired') });
    advance(-120);
    expect(await verifyAgentDeployment(current, { ...failing, expect: { workload: CRITIC_WORKLOAD } })).toEqual({ ok: false, reason: 'workload', ...coded('deployment_mismatch') });
    // With nothing else wrong, the lookup's failure is the refusal, and no issuer it may not believe is resolved.
    expect(await verifyAgentDeployment(current, failing)).toEqual({ ok: false, reason: 'unavailable', ...coded('runtime_error') });
    expect(resolve).not.toHaveBeenCalled();
  });

  it('gives no transient code to a credential it found to break a rule whose code is not transient, though its clock failed', async () => {
    const { acme, options, deploy } = await world();
    const broken = {
      ...options,
      now: (): number => {
        throw new Error('clock unavailable');
      },
    };
    const current = await deploy();
    const forged = { ...current, id: 'urn:uuid:another' };
    const misused = await resignedWithProof(current, acme.signer, { proofPurpose: 'authentication' });
    expect(await verifyAgentDeployment(current, { ...broken, expect: { workload: CRITIC_WORKLOAD } })).toEqual({ ok: false, reason: 'workload', ...coded('deployment_mismatch') });
    expect(await verifyAgentDeployment(misused, broken)).toEqual({ ok: false, reason: 'signature', ...coded('key_not_authorized') });
    expect(await verifyAgentDeployment(forged, broken)).toEqual({ ok: false, reason: 'signature', ...coded('invalid_proof') });
    // With nothing else wrong, the clock's failure is the refusal.
    expect(await verifyAgentDeployment(current, broken)).toEqual({ ok: false, reason: 'clock', ...coded('runtime_error') });
  });
});

describe('a length of time that is not a number', () => {
  // Every comparison with NaN is false, so a window held to it never closes.
  it.each([Number.NaN, -1, Number.POSITIVE_INFINITY])('is not what a deployment credential is held to: a clock tolerance of %s', async (clockToleranceSec) => {
    const { options, deploy } = await world();
    await expect(verifyAgentDeployment(await deploy(), { ...options, clockToleranceSec })).rejects.toThrow(RangeError);
    // Whatever it is handed: the mistake is in the configuration, not in the credential.
    await expect(verifyAgentDeployment('not a credential', { ...options, clockToleranceSec })).rejects.toThrow(RangeError);
  });

  it('holds a deployment to the clock tolerance it is given', async () => {
    const { options, deploy, advance } = await world();
    const credential = await deploy({ validUntil: T0 + 60_000 });
    advance(65);
    expect((await verifyAgentDeployment(credential, options)).ok).toBe(true);
    expect(await verifyAgentDeployment(credential, { ...options, clockToleranceSec: 0 })).toEqual({ ok: false, reason: 'expired', ...coded('deployment_expired') });
    advance(1);
    expect(await verifyAgentDeployment(credential, options)).toEqual({ ok: false, reason: 'expired', ...coded('deployment_expired') });
    expect((await verifyAgentDeployment(credential, { ...options, clockToleranceSec: 30 })).ok).toBe(true);
  });
});

describe('the clock a deployment credential is held to', () => {
  it('refuses a credential on a clock that throws as the clock’s fault, and says nothing against the credential', async () => {
    const { options, deploy } = await world();
    const credential = await deploy();
    const now = (): number => {
      throw new Error('clock unavailable');
    };
    expect(await verifyAgentDeployment(credential, { ...options, now })).toEqual({ ok: false, reason: 'clock', ...coded('runtime_error') });
  });

  // No date can be held to such a clock, and that says nothing of the credential.
  it.each<[string, unknown]>([
    ['NaN', Number.NaN],
    ['infinity', Number.POSITIVE_INFINITY],
    ['1e300', 1e300],
    ['a millisecond past the range of a date', 8.64e15 + 1],
    ['a word', 'now'],
  ])('refuses a credential on a clock that gives %s as the clock’s fault, and says nothing against the credential', async (_name, instant) => {
    const { options, deploy } = await world();
    const credential = await deploy({ validUntil: T0 + 86_400_000 });
    expect(await verifyAgentDeployment(credential, options)).toMatchObject({ ok: true });
    expect(await verifyAgentDeployment(credential, { ...options, now: () => instant as number })).toEqual({ ok: false, reason: 'clock', ...coded('runtime_error') });
  });

  it('reads the time of day when it is given no clock', async () => {
    const { options, deploy } = await world();
    const { now: _clock, ...unclocked } = options;
    expect(await verifyAgentDeployment(await deploy(), unclocked)).toMatchObject({ ok: true });
    expect(await verifyAgentDeployment(await deploy({ validUntil: T0 + 1000 }), unclocked)).toEqual({ ok: false, reason: 'expired', ...coded('deployment_expired') });
  });

  it.each<[string, unknown]>([
    ['a number', T0],
    ['null', null],
    ['a word', 'now'],
  ])('is no clock in %s, found before any credential is read', async (_name, now) => {
    const { options, deploy } = await world();
    const resolve = vi.fn(options.didResolver.resolve);
    const given = { ...options, didResolver: { resolve }, now: now as () => number };
    await expect(verifyAgentDeployment(await deploy(), given)).rejects.toThrow('now must be a function');
    await expect(verifyAgentDeployment('not a credential', given)).rejects.toThrow(TypeError);
    expect(resolve).not.toHaveBeenCalled();
  });
});
