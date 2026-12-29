/**
 * Test helper: a delegation gate in front of one tool, as a client meets it. A server with a fresh
 * did:key identity trusts the given issuers as roots, and its tool, `orders.place`, answers
 * `placed`, counts its runs and keeps the context it is called with. A call's answer is `ran`, or
 * the `error` of a refusal or a challenge, with its reason; in a session, whether the answer carries
 * the server's response proof, and whether that proof verifies as its client checks a refusal's.
 */
import { vi } from 'vitest';
import type { AuditTrailService } from '../../../audit/service.js';
import { logger } from '../../../logging/index.js';
import type { DIDResolver } from '../../../delegation/vc-verifier.types.js';
import type { CryptoProvider, FetchProvider, NonceCacheProvider } from '../../../providers/base.js';
import type { GrantStore } from '../../../providers/grant-store.js';
import { didKeyFragment, generateDidKeyFromBase64 } from '../../../utils/did-helpers.js';
import { createKyaOsMiddleware } from '../../with-kya-os.js';
import type { KyaOsDelegationConfig } from '../../with-kya-os.config-types.js';
import type { KyaOsCallContext } from '../../with-kya-os.types.js';
import { crypto, handshake, proofOf, served, verifyReceived } from './received-proof.js';

/** How the operator's log line for a delegation the gate refused begins, before the refusal's reason. */
const REFUSED_LINE = '[kya-os] Delegation verification failed for "orders.place": ';

/** How the gate resolves an issuer's DID: through a resolver, or by fetching a did:web document itself. */
export type Resolution = { readonly didResolver: DIDResolver } | { readonly fetchProvider: FetchProvider };

/** A server's identity: its did:key, and the key pair that DID is of. */
export interface GateServer {
  readonly did: string;
  readonly keys: { readonly publicKey: string; readonly privateKey: string };
}

/** A fresh server identity, for a case whose delegation names its server as its audience before the gate is built. */
export async function gateServer(): Promise<GateServer> {
  const keys = await crypto.generateKeyPair();
  return { did: generateDidKeyFromBase64(keys.publicKey), keys };
}

export interface GateOptions {
  /** The server's identity (default: a fresh one). */
  readonly server?: GateServer;
  /** The issuers the gate trusts as roots, if any: `config` may pin the root otherwise. */
  readonly trustedRootIssuers?: string[];
  /** The middleware's `development` switch (default: off). */
  readonly development?: boolean;
  readonly resolution?: Resolution;
  /** The server's crypto (default: Node's). */
  readonly provider?: CryptoProvider;
  /** The scope the tool needs (default: `orders:place`). */
  readonly scopeId?: string;
  /** The audit store that receives the gate's events. */
  readonly record?: AuditTrailService['record'];
  readonly grantStore?: GrantStore;
  /** Where used proofs are kept (default: the middleware's own, in memory). */
  readonly nonceCache?: NonceCacheProvider;
  /** Further `delegation` options of the middleware. */
  readonly config?: KyaOsDelegationConfig;
  /** What the tool does, in place of answering `placed`: given the arguments it is called with, and its context. */
  readonly tool?: (args: Record<string, unknown>, context: KyaOsCallContext | undefined) => Promise<void> | void;
}

/** What a call carries beside its delegation: further arguments, such as `_kyaos_entry_note`, and its `params._meta`. */
export interface Carried {
  readonly args?: Record<string, unknown>;
  readonly requestMeta?: Record<string, unknown>;
}

export async function delegationGate({
  server: identity,
  trustedRootIssuers,
  resolution,
  provider = crypto,
  scopeId = 'orders:place',
  record,
  grantStore,
  nonceCache,
  config,
  development,
  tool,
}: GateOptions) {
  const { did, keys: server } = identity ?? (await gateServer());
  const kyaos = await served(createKyaOsMiddleware(
    {
      identity: { did, kid: `${did}#${didKeyFragment(did)}`, ...server },
      session: { sessionTtlMinutes: 60 },
      delegation: { ...config, ...resolution, ...(trustedRootIssuers === undefined ? {} : { trustedRootIssuers }) },
      ...(development === undefined ? {} : { development }),
      ...(record === undefined ? {} : { audit: { record } }),
      ...(grantStore === undefined ? {} : { grantStore }),
      ...(nonceCache === undefined ? {} : { nonceCache }),
    },
    provider,
  ));
  let runs = 0;
  const contexts: (KyaOsCallContext | undefined)[] = [];
  const handler = kyaos.wrapWithDelegation(
    'orders.place',
    { scopeId, consentUrl: 'https://acme.example/consent' },
    async (args, _sessionId, context) => {
      runs += 1;
      contexts.push(context);
      await tool?.(args, context);
      return { content: [{ type: 'text', text: 'placed' }] };
    },
  );
  /**
   * The answer to a call in `sessionId` (default: none) with `delegation`, or with none when it is undefined, and with what
   * `carried` adds.
   */
  const answer = async (delegation: unknown, sessionId?: string, carried: Carried = {}) => {
    const args = { ...(delegation === undefined ? {} : { _kyaos_delegation: delegation }), ...carried.args };
    const result = await handler(args, sessionId, carried.requestMeta === undefined ? undefined : { requestMeta: carried.requestMeta });
    const text = result.content[0]!.text;
    const denial = text === 'placed' ? undefined : (JSON.parse(text) as { error: string; reason?: string });
    return { result, outcome: denial?.error ?? 'ran', reason: denial?.reason };
  };
  return {
    call: async (delegation: unknown) => (await answer(delegation)).outcome,
    /** The gate's answer to a call with what `carried` adds, in `sessionId` when one is given. It watches no log, so calls may run together. */
    callWith: async (delegation: unknown, carried: Carried, sessionId?: string) => (await answer(delegation, sessionId, carried)).outcome,
    /**
     * The gate's answer to a call with `delegation`: `ran`, or, for a refusal, the code it logged
     * for the operator, which the client is not told. It watches the logger's warnings for the
     * call alone, so a test that watches them itself does not use it.
     */
    coded: async (delegation: unknown) => {
      const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
      try {
        const { outcome } = await answer(delegation);
        if (outcome === 'ran') return outcome;
        const logged = warn.mock.calls.find(([line]) => String(line).startsWith(REFUSED_LINE));
        return logged === undefined ? `${outcome}, with no code logged` : (logged[1] as { code: string }).code;
      } finally {
        warn.mockRestore();
      }
    },
    /**
     * The gate's answer to a call with `delegation`, or with none, and with what `carried` adds, in `sessionId` when one is
     * given: `ran`; for a refusal of the delegation, the code the gate logged for the operator, with `(transient)` after it
     * when the log says it is; or, for any other refusal, its `error`. It watches the logger's warnings for the call alone.
     */
    logged: async (delegation: unknown, carried: Carried = {}, sessionId?: string) => {
      const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
      try {
        const { outcome } = await answer(delegation, sessionId, carried);
        if (outcome === 'ran') return outcome;
        const logged = warn.mock.calls.find(([line]) => String(line).startsWith(REFUSED_LINE));
        if (logged === undefined) return outcome;
        const { code, transient } = logged[1] as { code: string; transient?: boolean };
        return transient === true ? `${code} (transient)` : code;
      } finally {
        warn.mockRestore();
      }
    },
    /**
     * The reason the gate logged for the operator, whole, as it refused a call with `delegation` and with what `carried`
     * adds; `ran` for a call it let through, and `undefined` for a refusal it logged no reason for.
     */
    loggedReason: async (delegation: unknown, carried: Carried = {}) => {
      const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
      try {
        const { outcome } = await answer(delegation, undefined, carried);
        if (outcome === 'ran') return outcome;
        const line = warn.mock.calls.map(([line]) => String(line)).find((line) => line.startsWith(REFUSED_LINE));
        return line?.slice(REFUSED_LINE.length);
      } finally {
        warn.mockRestore();
      }
    },
    /** The gate's answer in `sessionId`, to a call with `delegation`, or with none. */
    callIn: async (sessionId: string, delegation?: unknown) => (await answer(delegation, sessionId)).outcome,
    /** The gate's answer, and its reason for a refusal. */
    reasoned: async (delegation: unknown) => {
      const { outcome, reason } = await answer(delegation);
      return { outcome, reason };
    },
    /** The whole JSON answer to a refused call with `delegation` and with what `carried` adds, in `sessionId` when one is given, or `ran`. */
    refusal: async (delegation: unknown, carried: Carried = {}, sessionId?: string) => {
      const text = (await answer(delegation, sessionId, carried)).result.content[0]!.text;
      return text === 'placed' ? 'ran' : (JSON.parse(text) as Record<string, unknown>);
    },
    /** What the gate's server answers a client's handshake. */
    shake: async () => {
      const asked = { nonce: globalThis.crypto.randomUUID(), audience: did, timestamp: Math.floor(Date.now() / 1000) };
      return JSON.parse((await kyaos.handleHandshake(asked)).content[0]!.text) as { success: boolean; error?: Record<string, unknown> };
    },
    /** A session a client establishes with the gate's server. */
    session: () => handshake(kyaos),
    /**
     * The gate's answer in a fresh session, its reason for a refusal, whether it carries the gate's
     * response proof, and whether that proof verifies as its client checks a refusal's: it signs
     * the reason the client reads, over the call's arguments less the `_kyaos` control arguments,
     * which a proof does not cover (and a delegation the test sends may hold a lone surrogate,
     * which a request hash cannot).
     */
    inSession: async (delegation: unknown, carried: Carried = {}) => {
      const { result, outcome, reason } = await answer(delegation, await handshake(kyaos), carried);
      const proof = proofOf(result);
      const received = result as unknown as Record<string, unknown>;
      const verified = proof !== undefined && proof.meta.reason === reason &&
        (await verifyReceived(received, { signer: did, toolName: 'orders.place', params: {}, binds: 'nothing' })).valid;
      return { outcome, reason, proved: proof !== undefined, verified };
    },
    /** The whole JSON answer in a fresh session to a call without a delegation, and whether the gate's response proof verifies over that answer. */
    challengedInSession: async (carried: Carried = {}) => {
      const { result } = await answer(undefined, await handshake(kyaos), carried);
      const { valid } = await verifyReceived(result as unknown as Record<string, unknown>, { signer: did, toolName: 'orders.place', params: {}, binds: 'content' });
      return { answer: JSON.parse(result.content[0]!.text) as Record<string, unknown>, verified: valid };
    },
    runs: () => runs,
    /** The context of each call the tool ran, in order. */
    contexts,
  };
}
