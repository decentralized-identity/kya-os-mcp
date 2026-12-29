import { describe, it, expect, vi, afterEach } from 'vitest';
import { createKyaOsMiddleware, type KyaOsDelegationConfig } from '../with-kya-os.js';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { generateDidKeyFromBase64 } from '../../utils/did-helpers.js';
import { DelegationCredentialIssuer, type IssueDelegationOptions } from '../../delegation/vc-issuer.js';
import { createUnsignedVCJWT, completeVCJWT, canonicalizeJSON } from '../../delegation/utils.js';
import { JWT_NBF_LEEWAY_SECONDS } from '../../delegation/vc-jwt-verify.js';
import { generateRequestProof } from '../../delegation/holder-binding.js';
import { MemoryGrantStore, type Grant } from '../../providers/grant-store.js';
import { wrapDelegationAsVC, type DelegationCredential, type Proof } from '../../types/protocol.js';
import type { NonceCacheProvider } from '../../providers/base.js';
import { logger } from '../../logging/index.js';
import type { ProofAgentIdentity } from '../../proof/generator.js';
import type { AuditTrailService } from '../../audit/service.js';
import { base64urlEncodeFromBytes } from '../../utils/base64.js';
import { served } from './helpers/received-proof.js';
import { anyRootUnlessListed } from './helpers/root-issuers.js';

/**
 * Durable-grant retry resolution (spec §A). On a no-delegation (retry) call the
 * middleware resolves an existing grant from the GrantStore — holder-of-key
 * first (agent-anchored, proof-gated), then the session bearer capability — so a
 * fresh instance with empty memory authorizes the retry with NO re-paste of the
 * VC. The confused-deputy gate (§A.4) is the security crux: a grant for agent A
 * must never resolve without A's verified holder-of-key proof.
 */

const crypto = new NodeCryptoProvider();
const SCOPE = 'cart:write';
const TOOL = 'checkout';

async function makeIdentity(): Promise<ProofAgentIdentity> {
  const kp = await crypto.generateKeyPair();
  const did = generateDidKeyFromBase64(kp.publicKey);
  return {
    did,
    kid: `${did}#${did.replace('did:key:', '')}`,
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
  };
}

async function makeServer(opts: {
  server?: ProofAgentIdentity;
  holderBinding?: KyaOsDelegationConfig['holderBinding'];
  grantStore?: MemoryGrantStore;
  delegation?: KyaOsDelegationConfig;
  auditRecord?: Pick<AuditTrailService, 'record'>['record'];
} = {}) {
  const server = opts.server ?? (await makeIdentity());
  const middleware = await served(createKyaOsMiddleware(
    {
      identity: server,
      session: { sessionTtlMinutes: 60 },
      delegation: anyRootUnlessListed({ ...opts.delegation, ...(opts.holderBinding ? { holderBinding: opts.holderBinding } : {}) }),
      ...(opts.grantStore ? { grantStore: opts.grantStore } : {}),
      ...(opts.auditRecord ? { audit: { record: opts.auditRecord } } : {}),
    },
    crypto,
  ));
  return { server, middleware };
}

type TestCredentialOptions = {
  issuer?: ProofAgentIdentity;
  constraints?: Partial<DelegationCredential['credentialSubject']['delegation']['constraints']>;
  parentId?: string;
  issuance?: IssueDelegationOptions;
};

/** Issue a delegation VC (issuer-signed) naming `subjectDid` as the holder. */
async function issueVC(
  subjectDid: string,
  scopes: string[] = [SCOPE],
  controller?: string,
  crisp?: { resource: string; matcher: 'exact' | 'prefix' | 'regex' }[],
  opts: TestCredentialOptions = {},
): Promise<DelegationCredential> {
  const issuer = opts.issuer ?? await makeIdentity();
  const signingFn = async (canonicalVC: string, _issuerDid: string, kid: string): Promise<Proof> => {
    const sig = await crypto.sign(new TextEncoder().encode(canonicalVC), issuer.privateKey);
    return {
      type: 'Ed25519Signature2020',
      created: new Date().toISOString(),
      verificationMethod: kid,
      proofPurpose: 'assertionMethod',
      proofValue: base64urlEncodeFromBytes(sig),
    };
  };
  const credentialIssuer = new DelegationCredentialIssuer(
    { getDid: () => issuer.did, getKeyId: () => issuer.kid, getPrivateKey: () => issuer.privateKey },
    signingFn,
  );
  return credentialIssuer.createAndIssueDelegation({
    id: `del-${Date.now()}-${Math.random().toString(16).slice(2)}`,
    issuerDid: issuer.did,
    subjectDid,
    ...(controller ? { controller } : {}),
    ...(opts.parentId ? { parentId: opts.parentId } : {}),
    constraints: {
      scopes,
      ...(crisp ? { crisp: { scopes: crisp } } : {}),
      notAfter: Math.floor(Date.now() / 1000) + 3600,
      ...opts.constraints,
    },
  }, opts.issuance);
}

/** Issue a delegation as a VC-JWT string (compact JWT), naming `subjectDid`. */
async function issueVCJWT(
  subjectDid: string,
  scopes: string[] = [SCOPE],
  opts: TestCredentialOptions = {},
  timeClaims: { exp?: number; nbf?: number } = {},
): Promise<string> {
  const issuer = opts.issuer ?? await makeIdentity();
  const vc = await issueVC(subjectDid, scopes, undefined, undefined, { ...opts, issuer });
  const vcWithoutProof = { ...vc } as Record<string, unknown>;
  delete vcWithoutProof['proof'];
  const { encodedHeader, payload } = createUnsignedVCJWT(vcWithoutProof, { keyId: issuer.kid });
  const encodedPayload = base64urlEncodeFromBytes(new TextEncoder().encode(JSON.stringify({ ...payload, ...timeClaims })));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const sig = await crypto.sign(new TextEncoder().encode(signingInput), issuer.privateKey);
  return completeVCJWT(signingInput, base64urlEncodeFromBytes(sig));
}

async function openSession(
  middleware: Awaited<ReturnType<typeof makeServer>>['middleware'],
  serverDid: string,
): Promise<string> {
  const hs = await middleware.handleHandshake({
    nonce: `hs-${Date.now()}-${Math.random().toString(16).slice(2)}`,
    audience: serverDid,
    timestamp: Math.floor(Date.now() / 1000),
  });
  return JSON.parse(hs.content[0].text).sessionId as string;
}

function activeGrant(over: Partial<Grant>): Grant {
  return {
    id: over.id ?? `grant-${Math.random().toString(16).slice(2)}`,
    agentDid: over.agentDid ?? 'did:key:zUnknown',
    scopes: over.scopes ?? [SCOPE],
    issuedAt: over.issuedAt ?? Date.now(),
    status: over.status ?? 'active',
    ...over,
  };
}

const REACHED = { content: [{ type: 'text' as const, text: 'reached-handler' }] };
const handlerThatRuns = async () => REACHED;
const reached = (r: { content: Array<{ text: string }> }) => r.content[0]!.text === 'reached-handler';
const challenged = (r: { content: Array<{ text: string }> }) =>
  JSON.parse(r.content[0]!.text).error === 'needs_authorization';
/** What an answer that says a grant could not be checked gives as its error and its reason. */
const saidUnchecked = (r: { content: Array<{ text: string }> }) => {
  const { error, reason, unchecked } = JSON.parse(r.content[0]!.text) as Record<string, unknown>;
  expect(unchecked).toBe(true);
  return { error, reason };
};

function delegationHandler(middleware: Awaited<ReturnType<typeof makeServer>>['middleware']) {
  return middleware.wrapWithDelegation(
    TOOL,
    { scopeId: SCOPE, consentUrl: 'https://example.com/consent' },
    handlerThatRuns,
  );
}

describe('wrapWithDelegation — grant retry resolution', () => {
  it('getBySession: a no-delegation retry on the same session reuses the grant (no re-paste)', async () => {
    const store = new MemoryGrantStore();
    const { server, middleware } = await makeServer({ grantStore: store });
    const sessionId = await openSession(middleware, server.did);
    await store.bind(activeGrant({ agentDid: 'did:key:zAgent', sessionId, delegationCredential: await issueVC('did:key:zAgent') }));

    const result = await delegationHandler(middleware)({ item: 'laptop' }, sessionId);
    expect(reached(result)).toBe(true);
  });

  it('names the root issuer as the responsible party under a grant stored with a user DID', async () => {
    const store = new MemoryGrantStore();
    const events: Array<Parameters<AuditTrailService['record']>[0]> = [];
    const { server, middleware } = await makeServer({
      grantStore: store,
      auditRecord: async (event) => {
        events.push(event);
        return { status: 'pending', event: event as never };
      },
    });
    const sessionId = await openSession(middleware, server.did);
    // A grant stored before grants named a Responsible Party: its userDid is its leaf's controller.
    const delegationCredential = await issueVC('did:key:zAgent', [SCOPE], 'did:example:user');
    store.bind(activeGrant({ agentDid: 'did:key:zAgent', userDid: 'did:example:user', delegationCredential, sessionId }));

    const result = await delegationHandler(middleware)({ item: 'laptop' }, sessionId);

    expect(reached(result)).toBe(true);
    expect(events.find((event) => event.eventType === 'grant.used'))
      .toMatchObject({ responsibleParty: { kind: 'pairwise_did', did: delegationCredential.issuer } });
  });

  it('getByAgent: a session-less grant resolves behind a valid holder-of-key proof (portable)', async () => {
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { server, middleware } = await makeServer({ holderBinding: 'enforce', grantStore: store });
    await store.bind(activeGrant({ agentDid: agent.did, delegationCredential: await issueVC(agent.did) })); // no sessionId → agent-anchored

    const args = { item: 'laptop' };
    // The proof carries the agent's own session id (for structural validity);
    // the grant is agent-anchored, so resolution needs no server-side session.
    const proof = await generateRequestProof({
      identity: agent, crypto, toolName: TOOL, args, audience: server.did, sessionId: 'kyaos_agent_local',
    });
    // No server session and no delegation — only the proof proves possession.
    const result = await delegationHandler(middleware)({ ...args, _kyaos_proof: proof });
    expect(reached(result)).toBe(true);
  });

  it('end-to-end: first call challenges, a verified delegation binds a grant, the retry reuses it', async () => {
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { server, middleware } = await makeServer({ grantStore: store });
    const sessionId = await openSession(middleware, server.did);
    const handler = delegationHandler(middleware);

    // 1. No delegation, no grant yet → needs_authorization.
    const first = await handler({ item: 'laptop' }, sessionId);
    expect(challenged(first)).toBe(true);

    // 2. Paste the delegation once → handler runs AND a grant is bound.
    const vc = await issueVC(agent.did);
    const second = await handler({ item: 'laptop', _kyaos_delegation: vc }, sessionId);
    expect(reached(second)).toBe(true);
    const bound = await store.getByAgent(agent.did, [SCOPE]);
    expect(bound).toHaveLength(1);
    expect(bound[0]!.sessionId).toBe(sessionId);

    // 3. Retry with NO delegation on the same session → reused, no re-paste.
    const third = await handler({ item: 'laptop' }, sessionId);
    expect(reached(third)).toBe(true);
  });

  it('cross-instance: a grant bound on instance A is resolved on a fresh instance B via the shared store', async () => {
    const store = new MemoryGrantStore();
    const server = await makeIdentity();
    const agent = await makeIdentity();

    // Instance A: paste the delegation once (binds a session grant into the store).
    const a = await makeServer({ server, grantStore: store });
    const sessionId = await openSession(a.middleware, server.did);
    const vc = await issueVC(agent.did);
    const rA = await delegationHandler(a.middleware)(
      { item: 'laptop', _kyaos_delegation: vc },
      sessionId,
    );
    expect(reached(rA)).toBe(true);

    // Instance B: fresh middleware, EMPTY memory, same shared store + server DID.
    // The client resends its sessionId; the grant resolves with no re-paste.
    const b = await makeServer({ server, grantStore: store });
    const rB = await delegationHandler(b.middleware)({ item: 'laptop' }, sessionId);
    expect(reached(rB)).toBe(true);
  });

  // ── Confused-deputy safety (spec §A.4) ────────────────────────────────────

  it('CONFUSED DEPUTY: an agent grant never resolves without a holder-of-key proof', async () => {
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { server, middleware } = await makeServer({ holderBinding: 'enforce', grantStore: store });
    const sessionId = await openSession(middleware, server.did);
    // A session-less, agent-anchored grant exists for the agent.
    store.bind(activeGrant({ agentDid: agent.did }));

    // A caller who merely knows the agent DID but presents NO proof must be
    // challenged — the agent grant is unreachable without proven possession.
    const result = await delegationHandler(middleware)({ item: 'laptop' }, sessionId);
    expect(challenged(result)).toBe(true);
  });

  it('CONFUSED DEPUTY: a proof claiming agent A but signed by another key cannot resolve A\'s grant', async () => {
    const store = new MemoryGrantStore();
    const agentA = await makeIdentity();
    const attacker = await makeIdentity();
    const { server, middleware } = await makeServer({ holderBinding: 'enforce', grantStore: store });
    store.bind(activeGrant({ agentDid: agentA.did }));

    const args = { item: 'laptop' };
    // Forge a proof that DECLARES agent A as its subject but is signed by the
    // attacker's key (attacker knows A's DID, not A's private key).
    const forged = await generateRequestProof({
      identity: { did: agentA.did, kid: agentA.kid, privateKey: attacker.privateKey, publicKey: attacker.publicKey },
      crypto, toolName: TOOL, args, audience: server.did, sessionId: 'kyaos_attacker_local',
    });
    const result = await delegationHandler(middleware)({ ...args, _kyaos_proof: forged });
    expect(challenged(result)).toBe(true);
  });

  it('CONFUSED DEPUTY: a session-bound grant never resolves from another session', async () => {
    const store = new MemoryGrantStore();
    const { server, middleware } = await makeServer({ grantStore: store });
    const s1 = await openSession(middleware, server.did);
    const s2 = await openSession(middleware, server.did);
    store.bind(activeGrant({ agentDid: 'did:key:zAgent', sessionId: s1 }));

    // The grant is bound to s1; a call on s2 must be challenged.
    const result = await delegationHandler(middleware)({ item: 'laptop' }, s2);
    expect(challenged(result)).toBe(true);
  });

  it('a malformed string _kyaos_proof falls through to the challenge (no crash, no resolution)', async () => {
    const store = new MemoryGrantStore();
    const { server, middleware } = await makeServer({ holderBinding: 'enforce', grantStore: store });
    const sessionId = await openSession(middleware, server.did);
    store.bind(activeGrant({ agentDid: 'did:key:zAgent' }));

    const result = await delegationHandler(middleware)(
      { item: 'laptop', _kyaos_proof: 'not-json{{{' },
      sessionId,
    );
    expect(challenged(result)).toBe(true);
  });

  it('getByAgent: resolves when the holder-of-key proof is passed as a JSON string', async () => {
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { server, middleware } = await makeServer({ holderBinding: 'enforce', grantStore: store });
    await store.bind(activeGrant({ agentDid: agent.did, delegationCredential: await issueVC(agent.did) }));

    const args = { item: 'laptop' };
    const proof = await generateRequestProof({
      identity: agent, crypto, toolName: TOOL, args, audience: server.did, sessionId: 'kyaos_agent_local',
    });
    const result = await delegationHandler(middleware)(
      { ...args, _kyaos_proof: JSON.stringify(proof) },
      undefined,
    );
    expect(reached(result)).toBe(true);
  });

  it('binds the Responsible Party, the issuer, onto the grant, and not the controller the delegation names', async () => {
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { server, middleware } = await makeServer({ grantStore: store });
    const sessionId = await openSession(middleware, server.did);
    const userDid = 'did:web:user.example.com';
    const vc = await issueVC(agent.did, [SCOPE], userDid);

    const result = await delegationHandler(middleware)(
      { item: 'laptop', _kyaos_delegation: vc },
      sessionId,
    );
    expect(reached(result)).toBe(true);

    const [bound] = await store.getByAgent(agent.did, [SCOPE]);
    expect([bound?.responsibleParty, bound?.userDid]).toEqual([vc.issuer, undefined]);
    expect(bound?.scopes).toContain(SCOPE);
  });

  it('with the default (un-injected) grant store, a no-delegation call still challenges', async () => {
    const { server, middleware } = await makeServer(); // default MemoryGrantStore
    const sessionId = await openSession(middleware, server.did);
    const result = await delegationHandler(middleware)({ item: 'laptop' }, sessionId);
    expect(challenged(result)).toBe(true);
  });

  it('does NOT bind an unresolvable session-less grant under holderBinding off', async () => {
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { middleware } = await makeServer({ grantStore: store }); // holderBinding 'off' (default)
    const vc = await issueVC(agent.did);
    // No sessionId threaded → a bound grant would be unresolvable on retry, so
    // the bind is skipped (no orphan row). The verified call still runs.
    const result = await delegationHandler(middleware)({ item: 'laptop', _kyaos_delegation: vc });
    expect(reached(result)).toBe(true);
    expect(await store.getByAgent(agent.did, [SCOPE])).toEqual([]);
  });

  it('binds the required scope so a prefix-scoped delegation resolves on retry (F1)', async () => {
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { server, middleware } = await makeServer({ grantStore: store });
    const sessionId = await openSession(middleware, server.did);

    // The delegation grants a PREFIX scope ("cart:") with NO exact "cart:write";
    // getDelegationScopes returns [] for it, so without storing the required
    // scope the retry would re-challenge (exact coversScopes can't match "cart:").
    const vc = await issueVC(agent.did, [], undefined, [{ resource: 'cart:', matcher: 'prefix' }]);
    const first = await delegationHandler(middleware)({ item: 'laptop', _kyaos_delegation: vc }, sessionId);
    expect(reached(first)).toBe(true);

    const retry = await delegationHandler(middleware)({ item: 'laptop' }, sessionId);
    expect(reached(retry)).toBe(true);

    const [bound] = await store.getBySession(sessionId, [SCOPE]);
    expect(bound?.scopes).toContain(SCOPE);
  });

  it('upserts a single grant for repeated VC-paste of the same tuple (deterministic id) (F2)', async () => {
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { server, middleware } = await makeServer({ grantStore: store });
    const sessionId = await openSession(middleware, server.did);

    const vc = await issueVC(agent.did);
    await delegationHandler(middleware)({ item: 'laptop', _kyaos_delegation: vc }, sessionId);
    await delegationHandler(middleware)({ item: 'laptop', _kyaos_delegation: vc }, sessionId);

    // Same (agentDid, sessionId, scopes) ⇒ one deterministic id ⇒ one row.
    expect(await store.getByAgent(agent.did, [SCOPE])).toHaveLength(1);
  });

  // ── Branch coverage: VC-JWT bind, non-did:key proof, bind failure ─────────

  it('binds a grant carrying the credentialJwt when the delegation is a VC-JWT string', async () => {
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { server, middleware } = await makeServer({ grantStore: store });
    const sessionId = await openSession(middleware, server.did);

    const jwt = await issueVCJWT(agent.did);
    const result = await delegationHandler(middleware)(
      { item: 'laptop', _kyaos_delegation: jwt },
      sessionId,
    );
    expect(reached(result)).toBe(true);

    const [bound] = await store.getByAgent(agent.did, [SCOPE]);
    expect(bound?.credentialJwt).toBe(jwt);
    expect(reached(await delegationHandler(middleware)({ item: 'laptop' }, sessionId))).toBe(true);
  });

  it('resolveAgentGrant ignores a proof with no subject DID', async () => {
    const store = new MemoryGrantStore();
    const { server, middleware } = await makeServer({ holderBinding: 'enforce', grantStore: store });
    const sessionId = await openSession(middleware, server.did);
    const result = await delegationHandler(middleware)(
      { item: 'laptop', _kyaos_proof: { jws: 'x.y.z', meta: {} } },
      sessionId,
    );
    expect(challenged(result)).toBe(true);
  });

  it('resolveAgentGrant ignores a proof whose subject is not did:key (deferred to cnf binding)', async () => {
    const store = new MemoryGrantStore();
    const { server, middleware } = await makeServer({ holderBinding: 'enforce', grantStore: store });
    const sessionId = await openSession(middleware, server.did);
    const result = await delegationHandler(middleware)(
      { item: 'laptop', _kyaos_proof: { jws: 'x.y.z', meta: { did: 'did:web:agent.example.com' } } },
      sessionId,
    );
    expect(challenged(result)).toBe(true);
  });

  it('a grant-store bind failure does not break the already-authorized response', async () => {
    class ThrowingBindStore extends MemoryGrantStore {
      override async bind(): Promise<void> {
        throw new Error('store unavailable');
      }
    }
    const store = new ThrowingBindStore();
    const agent = await makeIdentity();
    const { server, middleware } = await makeServer({ grantStore: store });
    const sessionId = await openSession(middleware, server.did);

    const vc = await issueVC(agent.did);
    const result = await delegationHandler(middleware)(
      { item: 'laptop', _kyaos_delegation: vc },
      sessionId,
    );
    // bindGrantOnSuccess swallows the store failure — the handler still runs.
    expect(reached(result)).toBe(true);
  });
});


describe('durable delegation grant validation', () => {
  afterEach(() => vi.useRealTimers());

  it('requests authorization for opaque legacy rows', async () => {
    const store = new MemoryGrantStore();
    const { middleware } = await makeServer({ grantStore: store });
    await store.bind(activeGrant({ sessionId: 'legacy-session' }));
    expect(challenged(await delegationHandler(middleware)({}, 'legacy-session'))).toBe(true);
  });

  it.each(['off', 'warn'] as const)('preserves %s session reuse with current signed evidence', async (holderBinding) => {
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { middleware } = await makeServer({ grantStore: store, holderBinding });
    const handler = delegationHandler(middleware);
    expect(reached(await handler({ _kyaos_delegation: await issueVC(agent.did) }, 'session'))).toBe(true);
    expect(reached(await handler({}, 'session'))).toBe(true);
  });

  it('keeps non-did:key session reuse under the documented deferred binding policy', async () => {
    const store = new MemoryGrantStore();
    const { middleware } = await makeServer({ grantStore: store, holderBinding: 'enforce' });
    const handler = delegationHandler(middleware);
    const vc = await issueVC('did:web:agent.example.com');
    expect(reached(await handler({ _kyaos_delegation: vc }, 'session'))).toBe(true);
    expect(reached(await handler({}, 'session'))).toBe(true);
  });

  it('requires a current holder proof when enforce reuses a did:key session grant', async () => {
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const server = await makeIdentity();
    const initial = await makeServer({ server, grantStore: store });
    expect(reached(await delegationHandler(initial.middleware)({ _kyaos_delegation: await issueVC(agent.did) }, 'session'))).toBe(true);
    const enforced = await makeServer({ server, grantStore: store, holderBinding: 'enforce' });
    const handler = delegationHandler(enforced.middleware);
    expect(challenged(await handler({}, 'session'))).toBe(true);
    const proof = await generateRequestProof({ identity: agent, crypto, toolName: TOOL, args: {}, audience: server.did, sessionId: 'session' });
    expect(reached(await handler({ _kyaos_proof: proof }, 'session'))).toBe(true);
  });

  it.each(['subject', 'controller', 'scope'] as const)('revalidates the signed %s against cached grant metadata', async (mismatch) => {
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { middleware } = await makeServer({ grantStore: store });
    const vc = await issueVC(agent.did, mismatch === 'scope' ? ['cart:read'] : [SCOPE]);
    await store.bind(activeGrant({
      agentDid: mismatch === 'subject' ? 'did:key:other' : agent.did,
      ...(mismatch === 'controller' ? { userDid: 'did:web:other.example' } : {}),
      delegationCredential: vc,
      sessionId: 'session',
    }));
    expect(challenged(await delegationHandler(middleware)({}, 'session'))).toBe(true);
  });

  it('rechecks audience on a different middleware identity', async () => {
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const a = await makeServer({ grantStore: store });
    const b = await makeServer({ grantStore: store });
    const vc = await issueVC(agent.did, [SCOPE], undefined, undefined, { constraints: { audience: a.server.did } });
    expect(reached(await delegationHandler(a.middleware)({ _kyaos_delegation: vc }, 'session'))).toBe(true);
    expect(challenged(await delegationHandler(b.middleware)({}, 'session'))).toBe(true);
  });

  it.each([['object', 'revoked'], ['object', 'unavailable'], ['jwt', 'revoked'], ['jwt', 'unavailable']] as const)('rechecks live status on direct calls and grant reuse: %s %s', async (format, state) => {
    let allowed = true;
    const checkStatus = vi.fn(async () => {
      if (!allowed && state === 'unavailable') throw new Error('status provider unavailable');
      return !allowed; // StatusList resolver returns whether the revocation bit is set.
    });
    const store = new MemoryGrantStore();
    const { middleware } = await makeServer({ grantStore: store, delegation: { statusListResolver: { checkStatus } } });
    const credentialOptions: TestCredentialOptions = { issuance: { credentialStatus: {
      id: 'https://status.example/1#0', type: 'StatusList2021Entry', statusPurpose: 'revocation',
      statusListIndex: '0', statusListCredential: 'https://status.example/1',
    } } };
    const subject = (await makeIdentity()).did;
    const vc = format === 'jwt'
      ? await issueVCJWT(subject, [SCOPE], credentialOptions)
      : await issueVC(subject, [SCOPE], undefined, undefined, credentialOptions);
    const handler = delegationHandler(middleware);
    expect(reached(await handler({ _kyaos_delegation: vc }, 'session'))).toBe(true);
    expect(reached(await handler({}, 'session'))).toBe(true);
    allowed = false;
    // The person is asked either way. For a grant whose status cannot be read, the answer says so, with the reason a call that brings it gets.
    const again = await handler({}, 'session');
    const brought = await handler({ _kyaos_delegation: vc }, 'session');
    expect(JSON.parse(brought.content[0]!.text).error).toBe('delegation_invalid');
    expect(challenged(again)).toBe(true);
    if (state === 'revoked') expect(JSON.parse(again.content[0]!.text)).not.toHaveProperty('unchecked');
    else expect(saidUnchecked(again)).toEqual({ ...saidUnchecked(brought), error: 'needs_authorization' });
    expect(checkStatus).toHaveBeenCalledTimes(4);
  });

  it('does not reuse a grant past its recorded expiry, even when a store returns it', async () => {
    const agent = await makeIdentity();
    const vc = await issueVC(agent.did);
    class UnfilteredStore extends MemoryGrantStore {
      override async getBySession(): Promise<Grant[]> {
        return [activeGrant({ agentDid: agent.did, sessionId: 'session', expiresAt: Date.now() - 1000, delegationCredential: vc })];
      }
    }
    const { middleware } = await makeServer({ grantStore: new UnfilteredStore() });
    expect(challenged(await delegationHandler(middleware)({}, 'session'))).toBe(true);
  });

  it('ignores a grant a store returns for a different session', async () => {
    const agent = await makeIdentity();
    const vc = await issueVC(agent.did);
    class LooseStore extends MemoryGrantStore {
      override async getBySession(): Promise<Grant[]> {
        return [activeGrant({ agentDid: agent.did, sessionId: 'someone-else', delegationCredential: vc })];
      }
    }
    const { middleware } = await makeServer({ grantStore: new LooseStore() });
    expect(challenged(await delegationHandler(middleware)({}, 'session'))).toBe(true);
  });

  it('on the holder-proof path, passes over grants for another session or agent and unusable rows', async () => {
    const agent = await makeIdentity();
    const vc = await issueVC(agent.did);
    let rows: Grant[] = [];
    class OrderedStore extends MemoryGrantStore {
      override async getByAgent(): Promise<Grant[]> {
        return rows;
      }
    }
    const { server, middleware } = await makeServer({ holderBinding: 'enforce', grantStore: new OrderedStore() });
    const call = async () => {
      const args = { item: 'laptop' };
      const proof = await generateRequestProof({
        identity: agent, crypto, toolName: TOOL, args, audience: server.did, sessionId: 'session',
      });
      return delegationHandler(middleware)({ ...args, _kyaos_proof: proof }, 'session');
    };
    const passedOver = [
      activeGrant({ agentDid: agent.did, sessionId: 'someone-else', delegationCredential: vc }),
      activeGrant({ agentDid: 'did:key:zSomeoneElse', delegationCredential: vc }),
      activeGrant({ agentDid: agent.did, status: 'revoked', delegationCredential: vc }),
    ];

    rows = passedOver;
    expect(challenged(await call())).toBe(true);

    rows = [...passedOver, activeGrant({ agentDid: agent.did, delegationCredential: vc })];
    expect(reached(await call())).toBe(true);
  });

  it('says that the stored credential could not be checked while it cannot be verified again', async () => {
    let resolverDown = false;
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { middleware } = await makeServer({
      grantStore: store,
      delegation: {
        // Null falls back to built-in did:key resolution; throwing simulates an outage.
        didResolver: { resolve: async () => { if (resolverDown) throw new Error('resolver down'); return null; } },
        verificationCache: { ttlMs: 0 },
      },
    });
    const handler = delegationHandler(middleware);
    expect(reached(await handler({ _kyaos_delegation: await issueVCJWT(agent.did) }, 'session'))).toBe(true);
    resolverDown = true;
    expect(saidUnchecked(await handler({}, 'session'))).toMatchObject({ error: 'needs_authorization' });
    resolverDown = false;
    expect(reached(await handler({}, 'session'))).toBe(true);
  });

  it('denies reuse of malformed stored evidence without resolving its issuer', async () => {
    const agent = await makeIdentity();
    const resolve = vi.fn(async () => null);
    const segment = (json: string) => base64urlEncodeFromBytes(new TextEncoder().encode(json));
    const [, claims, signature] = (await issueVCJWT(agent.did)).split('.');
    const malformed = [
      // A `kid` that is not a string is malformed (RFC 7515 §4.1.4), so the
      // token is rejected before any issuer key is looked up.
      `${segment('{"alg":"EdDSA","typ":"JWT","kid":42}')}.${claims}.${signature}`,
      // A JSON `null` claims set has no `vc` to read, so the credential is
      // refused as malformed, before any issuer is resolved.
      `${segment('{"alg":"EdDSA"}')}.${segment('null')}.sig`,
    ];
    for (const credentialJwt of malformed) {
      class StoredEvidence extends MemoryGrantStore {
        override async getBySession(): Promise<Grant[]> {
          return [activeGrant({ agentDid: agent.did, sessionId: 'session', credentialJwt })];
        }
      }
      const { middleware } = await makeServer({
        grantStore: new StoredEvidence(),
        delegation: { didResolver: { resolve }, verificationCache: { ttlMs: 0 } },
      });
      expect(challenged(await delegationHandler(middleware)({}, 'session'))).toBe(true);
    }
    expect(resolve).not.toHaveBeenCalled();
  });

  it('does not authorize a holder proof alone when no grant exists', async () => {
    const agent = await makeIdentity();
    const { server, middleware } = await makeServer({ holderBinding: 'enforce', grantStore: new MemoryGrantStore() });
    const args = { item: 'laptop' };
    const proof = await generateRequestProof({ identity: agent, crypto, toolName: TOOL, args, audience: server.did, sessionId: 'session' });
    expect(challenged(await delegationHandler(middleware)({ ...args, _kyaos_proof: proof }, 'session'))).toBe(true);
  });

  it('does not rely on custom stores to filter inactive records', async () => {
    const agent = await makeIdentity();
    const vc = await issueVC(agent.did);
    class UnfilteredStore extends MemoryGrantStore {
      override async getBySession(): Promise<Grant[]> {
        return [activeGrant({ agentDid: agent.did, sessionId: 'session', status: 'expired', delegationCredential: vc })];
      }
    }
    const { middleware } = await makeServer({ grantStore: new UnfilteredStore() });
    expect(challenged(await delegationHandler(middleware)({}, 'session'))).toBe(true);
  });

  it('retains a snapshot of the object credential and applies its earliest leaf expiry', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-09-22T12:00:00.000Z'));
    const notAfter = Math.floor(Date.now() / 1000) + 60;
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { middleware } = await makeServer({ grantStore: store });
    const vc = await issueVC(agent.did, [SCOPE], undefined, undefined, {
      constraints: { notAfter }, issuance: { expirationDate: new Date(Date.now() + 600_000).toISOString() },
    });
    const handler = delegationHandler(middleware);
    expect(reached(await handler({ _kyaos_delegation: vc }, 'session'))).toBe(true);
    const [grant] = await store.getBySession('session');
    expect(grant?.expiresAt).toBe(notAfter * 1000);
    expect(grant?.delegationCredential).toEqual(vc);
    vc.credentialSubject.id = 'did:key:modified-input';
    expect(reached(await handler({}, 'session'))).toBe(true);
    vi.setSystemTime(new Date((notAfter + 1) * 1000));
    expect(challenged(await handler({}, 'session'))).toBe(true);
    expect(JSON.parse((await handler({ _kyaos_delegation: grant!.delegationCredential }, 'session')).content[0]!.text).error).toBe('delegation_invalid');
  });

  it.each([5, 600])('bounds JWT grants by the earlier envelope or VC expiry (envelope +%ss)', async (jwtLifetime) => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-09-22T12:00:00.000Z'));
    const now = Date.now() / 1000;
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    const { middleware } = await makeServer({ grantStore: store });
    const jwt = await issueVCJWT(agent.did, [SCOPE], { constraints: { notAfter: now + 60 } }, { exp: now + jwtLifetime });
    const handler = delegationHandler(middleware);
    expect(reached(await handler({ _kyaos_delegation: jwt }, 'session'))).toBe(true);
    const [grant] = await store.getBySession('session');
    expect(grant?.expiresAt).toBe((now + Math.min(jwtLifetime, 60)) * 1000);
    expect(reached(await handler({}, 'session'))).toBe(true);
    if (jwtLifetime === 5) {
      vi.advanceTimersByTime(5000);
      expect(challenged(await handler({}, 'session'))).toBe(true);
      expect(JSON.parse((await handler({ _kyaos_delegation: jwt }, 'session')).content[0]!.text).error).toBe('delegation_invalid');
      // Even an externally persisted row with a longer TTL must revalidate its JWT.
      await store.bind({ ...grant!, expiresAt: (now + 60) * 1000 });
      expect(challenged(await handler({}, 'session'))).toBe(true);
    }
  });

  it('rechecks JWT not-before constraints on externally retained grant evidence', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-09-22T12:00:00.000Z'));
    const store = new MemoryGrantStore();
    const agent = await makeIdentity();
    // Beyond the nbf clock-skew leeway, so the grant starts out not yet valid.
    const jwt = await issueVCJWT(agent.did, [SCOPE], {}, { nbf: Date.now() / 1000 + JWT_NBF_LEEWAY_SECONDS + 5 });
    await store.bind(activeGrant({ agentDid: agent.did, sessionId: 'session', credentialJwt: jwt }));
    const { middleware } = await makeServer({ grantStore: store });
    const handler = delegationHandler(middleware);
    expect(challenged(await handler({}, 'session'))).toBe(true);
    vi.advanceTimersByTime(5000);
    expect(reached(await handler({}, 'session'))).toBe(true);
  });

  it('revalidates ancestor resolution and revocation, with the shortest chain lifetime', async () => {
    const now = Math.floor(Date.now() / 1000);
    const middle = await makeIdentity();
    const agent = await makeIdentity();
    const server = await makeIdentity();
    const parent = await issueVC(middle.did, [SCOPE], undefined, undefined, { constraints: { notAfter: now + 60 } });
    const leaf = await issueVC(agent.did, [SCOPE], undefined, undefined, {
      issuer: middle, parentId: parent.credentialSubject.delegation.id,
      constraints: { audience: server.did, notAfter: now + 600 },
    });
    let revoked = false;
    let unavailable = false;
    const resolveDelegationChain = vi.fn(async () => {
      if (unavailable) throw new Error('chain unavailable');
      return [parent];
    });
    const store = new MemoryGrantStore();
    const { middleware } = await makeServer({ server, grantStore: store, delegation: {
      resolveDelegationChain, revocationChecker: { isRevoked: async () => ({ revoked, revokedAncestor: parent.credentialSubject.delegation.id }) },
    } });
    const handler = delegationHandler(middleware);
    expect(reached(await handler({ _kyaos_delegation: leaf }, 'session'))).toBe(true);
    expect((await store.getBySession('session'))[0]?.expiresAt).toBe((now + 60) * 1000);
    expect(reached(await handler({}, 'session'))).toBe(true);
    revoked = true;
    expect(challenged(await handler({}, 'session'))).toBe(true);
    expect(JSON.parse((await handler({ _kyaos_delegation: leaf }, 'session')).content[0]!.text).error).toBe('delegation_invalid');
    revoked = false;
    unavailable = true;
    expect(saidUnchecked(await handler({}, 'session'))).toMatchObject({ error: 'needs_authorization' });
    expect(resolveDelegationChain).toHaveBeenCalledTimes(5);
  });
});

describe('delegation issuer anchoring and nonce admission settings', () => {
  afterEach(() => vi.restoreAllMocks());

  /** Sign an arbitrary unsigned VC with `signer`, the way an attacker would. */
  async function signAs(signer: ProofAgentIdentity, unsigned: Record<string, unknown>): Promise<DelegationCredential> {
    const sig = await crypto.sign(new TextEncoder().encode(canonicalizeJSON(unsigned)), signer.privateKey);
    const proof: Proof = {
      type: 'Ed25519Signature2020', created: new Date().toISOString(), verificationMethod: signer.kid,
      proofPurpose: 'assertionMethod', proofValue: base64urlEncodeFromBytes(sig),
    };
    return { ...unsigned, proof } as DelegationCredential;
  }

  it('rejects an outsider-signed re-delegation that claims the parent subject as its issuer', async () => {
    const server = await makeIdentity();
    const user = await makeIdentity();
    const agent = await makeIdentity();
    const attacker = await makeIdentity();
    const parent = await issueVC(agent.did, [SCOPE], undefined, undefined, { issuer: user });
    const unsigned = {
      ...wrapDelegationAsVC({
        id: 'del-forged', issuerDid: agent.did, subjectDid: attacker.did, controller: user.did,
        vcId: 'urn:uuid:del-forged', parentId: parent.credentialSubject.delegation.id,
        constraints: { scopes: [SCOPE], audience: server.did, notAfter: Math.floor(Date.now() / 1000) + 3600 },
        signature: '', status: 'active', createdAt: Date.now(),
      }),
      issuer: attacker.did,
    } as Record<string, unknown>;
    const forged = await signAs(attacker, unsigned);
    const { middleware } = await makeServer({ server, delegation: { resolveDelegationChain: async () => [parent] } });
    const result = await delegationHandler(middleware)({ _kyaos_delegation: forged }, 'session');
    expect(reached(result)).toBe(false);
    expect(JSON.parse(result.content[0]!.text).error).toBe('delegation_invalid');
  });

  it('rejects a self-issued root outside trustedRootIssuers, on direct use and on grant reuse', async () => {
    const server = await makeIdentity();
    const user = await makeIdentity();
    const rogue = await makeIdentity();
    const store = new MemoryGrantStore();
    const { middleware } = await makeServer({ server, grantStore: store, delegation: { trustedRootIssuers: [user.did] } });
    const handler = delegationHandler(middleware);

    const selfIssued = await issueVC(rogue.did, [SCOPE], 'did:web:victim.example', undefined, { issuer: rogue });
    expect(JSON.parse((await handler({ _kyaos_delegation: selfIssued }, 'session')).content[0]!.text).error).toBe('delegation_invalid');

    // A row written straight into a shared store still has to pass the anchor on reuse.
    await store.bind(activeGrant({ agentDid: rogue.did, userDid: 'did:web:victim.example', sessionId: 'session', delegationCredential: selfIssued }));
    expect(challenged(await handler({}, 'session'))).toBe(true);

    const granted = await issueVC(rogue.did, [SCOPE], undefined, undefined, { issuer: user });
    expect(reached(await handler({ _kyaos_delegation: granted }, 'session'))).toBe(true);
    expect(reached(await handler({}, 'session'))).toBe(true);
  });

  it('refuses a root whose issuerDid is not the issuer of its credential', async () => {
    const server = await makeIdentity();
    const signer = await makeIdentity();
    const agent = await makeIdentity();
    const mismatched = await signAs(signer, {
      ...wrapDelegationAsVC({
        id: 'del-mismatch', issuerDid: 'did:web:user.example', subjectDid: agent.did,
        vcId: 'urn:uuid:del-mismatch',
        constraints: { scopes: [SCOPE], audience: server.did, notAfter: Math.floor(Date.now() / 1000) + 3600 },
        signature: '', status: 'active', createdAt: Date.now(),
      }),
      issuer: signer.did,
    } as Record<string, unknown>);
    const { middleware } = await makeServer({ server });
    const refused = JSON.parse((await delegationHandler(middleware)({ _kyaos_delegation: mismatched }, 'first')).content[0]!.text);
    expect(refused).toEqual({
      error: 'delegation_invalid',
      reason: `Root delegation del-mismatch names issuerDid "did:web:user.example" but its credential names issuer "${signer.did}"`,
    });
  });

  it('accepts a re-delegation that is wider than its parent, logging each finding once', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const now = Math.floor(Date.now() / 1000);
    const server = await makeIdentity();
    const user = await makeIdentity();
    const middle = await makeIdentity();
    const agent = await makeIdentity();
    const parent = await issueVC(middle.did, [SCOPE], undefined, undefined, {
      issuer: user, constraints: { audience: server.did, notAfter: now + 60 },
    });
    const leaf = await issueVC(agent.did, [SCOPE], undefined, undefined, {
      issuer: middle, parentId: parent.credentialSubject.delegation.id,
      constraints: { audience: [server.did, 'did:web:elsewhere.example'], notAfter: now + 600 },
    });
    const { middleware } = await makeServer({ server, delegation: { resolveDelegationChain: async () => [parent] } });
    const handler = delegationHandler(middleware);
    expect(reached(await handler({ _kyaos_delegation: leaf }, 'first'))).toBe(true);
    expect(reached(await handler({ _kyaos_delegation: leaf }, 'second'))).toBe(true);
    const leafId = leaf.credentialSubject.delegation.id;
    const reports = warn.mock.calls.map(([message]) => String(message)).filter((message) => message.includes(leafId));
    expect(reports).toHaveLength(2);
    expect(reports.some((message) => message.includes('expires after parent'))).toBe(true);
    expect(reports.some((message) => message.includes('names an audience parent') && message.includes('did:web:elsewhere.example'))).toBe(true);
  });

  describe('nonce caches without consume', () => {
    function legacyCache(): NonceCacheProvider {
      const seen = new Set<string>();
      return {
        has: async (nonce: string, did?: string) => seen.has(`${did}\0${nonce}`),
        add: async (nonce: string, _ttl: number, did?: string) => { seen.add(`${did}\0${nonce}`); },
        cleanup: async () => undefined,
        destroy: async () => undefined,
      } as unknown as NonceCacheProvider;
    }

    it('keep working, with a startup warning', async () => {
      const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
      const server = await makeIdentity();
      const middleware = createKyaOsMiddleware({ identity: server, session: { sessionTtlMinutes: 60 }, nonceCache: legacyCache() }, crypto);
      expect(warn.mock.calls.some(([message]) => String(message).includes('no atomic consume()'))).toBe(true);
      const nonce = `hs-${Math.random().toString(16).slice(2)}`;
      const first = await middleware.handleHandshake({ nonce, audience: server.did, timestamp: Math.floor(Date.now() / 1000) });
      expect(JSON.parse(first.content[0]!.text).sessionId).toEqual(expect.any(String));
      const replay = await middleware.handleHandshake({ nonce, audience: server.did, timestamp: Math.floor(Date.now() / 1000) });
      expect(JSON.parse(replay.content[0]!.text).sessionId).toBeUndefined();
    });

    it('are refused at creation when requireAtomicNonce is set', async () => {
      const server = await makeIdentity();
      expect(() => createKyaOsMiddleware(
        { identity: server, nonceCache: legacyCache(), requireAtomicNonce: true },
        crypto,
      )).toThrow('requireAtomicNonce');
    });

    it('do not affect the default in-memory cache under requireAtomicNonce', async () => {
      const server = await makeIdentity();
      expect(() => createKyaOsMiddleware({ identity: server, requireAtomicNonce: true }, crypto)).not.toThrow();
    });
  });
});
