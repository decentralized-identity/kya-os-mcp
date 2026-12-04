/**
 * Test helpers: a middleware with a fresh did:key identity, and verification
 * of a tool result's response proof as a client would run it, against the
 * result it received.
 */
import type { AuditTrailService } from '../../../audit/service.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import { isDeepStrictEqual } from 'node:util';
import {
  createKyaOsMiddleware,
  type KyaOsConfig,
  type KyaOsMiddleware,
  type KyaOsToolHandler,
  type KyaOsToolResult,
} from '../../with-kya-os.js';
import { createKyaOsTransport, type JSONRPCMessage, type Transport } from '../../kya-os-transport.js';
import { anyRootUnlessListed } from './root-issuers.js';
import { NodeCryptoProvider } from '../../../__tests__/utils/node-crypto-provider.js';
import { generateDidKeyFromBase64, didKeyFragment } from '../../../utils/did-helpers.js';
import { extractPublicKeyFromDidKey, publicKeyToJwk } from '../../../delegation/did-key-resolver.js';
import { KYA_OS_PROOF_META_KEY } from '../../../proof/generator.js';
import { ProofVerifier, type ProofVerificationResult } from '../../../proof/verifier.js';
import { MemoryNonceCacheProvider } from '../../../providers/memory.js';
import { SystemClockProvider } from '../../../providers/system-clock.js';
import { NoopFetchProvider } from '../../../providers/runtime-fetch.js';
import type { DetachedProof } from '../../../types/protocol.js';
import type { ReceivedCredential } from '../../../delegation/chain-digest.js';
import type { RequestProof } from '../../../proof/request-proof-digest.js';
import type { Ed25519JWK } from '../../../utils/crypto-service.js';

export const crypto = new NodeCryptoProvider();

/**
 * A middleware with a fresh did:key identity and `config`. Its delegated tools accept a delegation
 * from any issuer unless `config` lists the trusted root issuers (see `./root-issuers.ts`).
 */
export async function createMiddleware(
  config: Partial<Omit<KyaOsConfig, 'identity'>> = {},
): Promise<KyaOsMiddleware> {
  const keyPair = await crypto.generateKeyPair();
  const did = generateDidKeyFromBase64(keyPair.publicKey);
  return createKyaOsMiddleware(
    {
      identity: { did, kid: `${did}#${didKeyFragment(did)}`, ...keyPair },
      session: { sessionTtlMinutes: 60 },
      ...config,
      delegation: anyRootUnlessListed(config.delegation),
    },
    crypto,
  );
}

/** Establish a session the way a KYA-OS client does, and return its id. */
export async function handshake(kyaos: KyaOsMiddleware): Promise<string> {
  const result = await kyaos.handleHandshake({
    nonce: `nonce-${Math.random().toString(36).slice(2)}`,
    audience: kyaos.identity.did,
    timestamp: Math.floor(Date.now() / 1000),
  });
  return JSON.parse(result.content[0]!.text).sessionId as string;
}

/** Audit events as `eventType:outcome`, in the order they were recorded. */
export function auditEvents(): {
  events: string[];
  record: Pick<AuditTrailService, 'record'>['record'];
} {
  const events: string[] = [];
  const record: Pick<AuditTrailService, 'record'>['record'] = async (event) => {
    events.push(`${event.eventType}:${event.outcome}`);
    return { status: 'pending', event: event as never };
  };
  return { events, record };
}

/** A withKyaOs transport over a far end that records what it is sent. */
export interface TransportHarness {
  /** Every message the far end received, as JSON it would have read off the wire. */
  sent: JSONRPCMessage[];
  /**
   * Send `result` as the answer to a `tools/call` of `toolName` with `args`
   * (or, without a `toolName`, as an answer to no tracked call), as the MCP
   * SDK hands a result to its transport, and return the result as it left
   * the process.
   */
  send(
    result: KyaOsToolResult,
    call?: { toolName?: string; args?: Record<string, unknown>; meta?: Record<string, unknown> },
  ): Promise<Record<string, unknown>>;
  /**
   * Answer a `tools/call` of `toolName` with `args` as a server does: the
   * request reaches the transport first, then `run` makes the result, which
   * is sent as the answer. A `run` that throws is answered with an error, as
   * the MCP SDK answers a handler that throws, and its error is rethrown.
   */
  call(
    call: { toolName: string; args?: Record<string, unknown>; meta?: Record<string, unknown> },
    run: () => Promise<KyaOsToolResult>,
  ): Promise<Record<string, unknown>>;
}

/**
 * Connect `kyaos` to a withKyaOs transport, so its wrappers have an outer
 * layer: under the envelope profile they leave their proofs to it. Connect
 * before calling a wrapper, as a server connects before it serves calls.
 */
export async function connectTransport(kyaos: KyaOsMiddleware): Promise<TransportHarness> {
  const sent: JSONRPCMessage[] = [];
  const inner: Transport = {
    start: async () => {},
    close: async () => {},
    send: async (message) => {
      sent.push(JSON.parse(JSON.stringify(message)) as JSONRPCMessage);
    },
  };
  const wrapper = createKyaOsTransport(inner, kyaos);
  await wrapper.start();
  let id = 0;
  // Deliver the request of a `tools/call`, as a client sends it, and return its id.
  const request = (call: { toolName: string; args?: Record<string, unknown>; meta?: Record<string, unknown> }): number => {
    id += 1;
    inner.onmessage!({
      jsonrpc: '2.0',
      id,
      method: 'tools/call',
      params: { name: call.toolName, arguments: call.args ?? {}, ...(call.meta === undefined ? {} : { _meta: call.meta }) },
    });
    return id;
  };
  // The SDK hands the transport a result of its own making, not the
  // handler's object.
  const answer = async (answered: number, result: KyaOsToolResult): Promise<Record<string, unknown>> => {
    await wrapper.send({ jsonrpc: '2.0', id: answered, result: structuredClone(result) });
    return (sent.at(-1) as { result: Record<string, unknown> }).result;
  };
  return {
    sent,
    async send(result, call = {}) {
      // Without a tool name the result answers no call the transport
      // tracked, as a task result fetched later does.
      if (call.toolName !== undefined) return answer(request({ toolName: call.toolName, args: call.args, meta: call.meta }), result);
      id += 1;
      return answer(id, result);
    },
    async call(call, run) {
      const answered = request(call);
      let result: KyaOsToolResult;
      try {
        result = await run();
      } catch (error) {
        await wrapper.send({ jsonrpc: '2.0', id: answered, error: { code: -32603, message: String(error) } });
        throw error;
      }
      return answer(answered, result);
    },
  };
}

/**
 * `kyaos` as a server runs it: connected to a withKyaOs transport, so the
 * proofs it makes are made there. A handler the test calls is the handler the
 * MCP SDK would call: the transport sees the call's request first, and the
 * handler's result is sent through it as the answer, so the test gets what
 * the client receives. A handler the middleware calls in turn (a wrapped
 * handler inside a gate) is not sent on its own, as in a server, and neither
 * is a `proveOutcome` result made inside a handler. The proxy changes nothing
 * else: sessions, the proof generator and the handshake are the middleware's
 * own.
 */
export async function served(kyaos: KyaOsMiddleware): Promise<KyaOsMiddleware & { wire: TransportHarness }> {
  const wire = await connectTransport(kyaos);
  const inCall = new AsyncLocalStorage<true>();
  const serve = (toolName: string, handler: KyaOsToolHandler): KyaOsToolHandler =>
    async (args, sessionId, context) => {
      if (inCall.getStore()) return handler(args, sessionId, context);
      return await wire.call({ toolName, args }, () =>
        inCall.run(true, () => handler(args, sessionId, context))) as KyaOsToolResult;
    };
  return new Proxy(kyaos, {
    get(target, key, receiver) {
      switch (key) {
        case 'wire':
          return wire;
        case 'wrapWithProof':
          return (toolName: string, handler: KyaOsToolHandler) =>
            serve(toolName, target.wrapWithProof(toolName, handler));
        case 'wrapWithDelegation':
          return (toolName: string, config: Parameters<KyaOsMiddleware['wrapWithDelegation']>[1], handler: KyaOsToolHandler) =>
            serve(toolName, target.wrapWithDelegation(toolName, config, handler));
        case 'withPolicyGate':
          return target.withPolicyGate === undefined
            ? undefined
            : (toolName: string, handler: KyaOsToolHandler, opts?: Parameters<NonNullable<KyaOsMiddleware['withPolicyGate']>>[2]) =>
                serve(toolName, target.withPolicyGate!(toolName, handler, opts));
        case 'proveOutcome':
          return target.proveOutcome === undefined
            ? undefined
            : async (request: Parameters<NonNullable<KyaOsMiddleware['proveOutcome']>>[0]) =>
                inCall.getStore()
                  ? target.proveOutcome!(request)
                  : await wire.call({ toolName: request.toolName, args: request.args }, () =>
                      inCall.run(true, () => target.proveOutcome!(request))) as KyaOsToolResult;
        default:
          return Reflect.get(target, key, receiver);
      }
    },
  }) as KyaOsMiddleware & { wire: TransportHarness };
}

export function proofOf(result: object): DetachedProof | undefined {
  return ((result as { _meta?: unknown })._meta as Record<string, DetachedProof> | undefined)?.[KYA_OS_PROOF_META_KEY];
}

/**
 * Verify the proof a result carries, as its client would: signature, signer,
 * and the hashes recomputed over the request it sent and the result it got.
 * `binds` names what the proof is expected to cover of the result: the whole
 * envelope (less `_meta`), its content array, or nothing. `shape` names the
 * form the client holds the request in: the legacy `{ method: <tool>, params:
 * <arguments> }` (the default), or the `tools/call` request as sent. With a
 * `delegationChain`, root first, the proof must also bind that chain and
 * name its last credential, and must record a call that was allowed unless
 * `outcome` asks for another outcome. With a `requestProof`, the proof must
 * name it: the response proof for that call and no other. A proof that verifies must carry only the
 * meta its signature covers, which the verifier hands back; the valid result is
 * given without it.
 */
export async function verifyReceived(
  result: Record<string, unknown>,
  expected: {
    signer: string;
    toolName: string;
    params: Record<string, unknown>;
    binds: 'envelope' | 'content' | 'nothing';
    shape?: 'legacy' | 'tools/call';
    delegationChain?: readonly ReceivedCredential[];
    outcome?: NonNullable<DetachedProof['meta']['outcome']>;
    /** The request proof the client sent with the call, which the proof must name. */
    requestProof?: RequestProof;
  },
): Promise<ProofVerificationResult> {
  const proof = proofOf(result);
  if (proof === undefined) throw new Error('the result carries no response proof');
  const jwk = publicKeyToJwk(extractPublicKeyFromDidKey(expected.signer)!) as Ed25519JWK;
  jwk.kid = proof.meta.kid;
  const verifier = new ProofVerifier({
    cryptoProvider: crypto,
    clockProvider: new SystemClockProvider(),
    nonceCacheProvider: new MemoryNonceCacheProvider(),
    fetchProvider: new NoopFetchProvider(),
  });
  const response =
    expected.binds === 'envelope' ? { data: result }
      : expected.binds === 'content' ? { data: result.content }
        : undefined;
  const request = expected.shape === 'tools/call'
    ? { method: 'tools/call', params: { name: expected.toolName, arguments: expected.params } }
    : { method: expected.toolName, params: expected.params };
  const verified = await verifier.verifyProof(
    proof,
    jwk,
    {
      request,
      ...(response ? { response } : {}),
      ...(expected.delegationChain ? { delegationChain: expected.delegationChain } : {}),
      ...(expected.outcome ? { outcome: expected.outcome } : {}),
      ...(expected.requestProof ? { requestProof: expected.requestProof } : {}),
    },
    { expectedDid: expected.signer },
  );
  if (!verified.valid) return verified;
  if (!isDeepStrictEqual(verified.meta, proof.meta)) throw new Error('the proof carries meta its signature does not cover');
  return { valid: true };
}
