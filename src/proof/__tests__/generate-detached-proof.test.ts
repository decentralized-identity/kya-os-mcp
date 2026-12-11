/**
 * `generateDetachedProof` signs what `ProofGenerator.generateProof` signs, and both sign what 1.29.0
 * signed: the proofs below were made by that release, from the same identity, time and nonce.
 */
import { createHash } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import * as root from '../../index.js';
import { RESPONSE_PROOF_PROFILE_ENVELOPE } from '../../types/protocol.js';
import { generateDetachedProof, PRECOMPUTED_REQUEST_HASH, PROTECTED_HEADER_PARAMETERS, type InternalProofOptions } from '../generate-detached-proof.js';
import { ProofGenerator, type ProofOptions, type ProofSession, type ToolRequest, type ToolResponse } from '../generator.js';

/** Draws the same bytes each time, so a proof made twice is the same proof. */
class FixedCrypto extends NodeCryptoProvider {
  override async randomBytes(length: number): Promise<Uint8Array> {
    return new Uint8Array(length).fill(9);
  }
}

const crypto = new FixedCrypto();
const signer = { did: 'did:web:agent.example', kid: 'did:web:agent.example#key-1', privateKey: Buffer.alloc(32, 7).toString('base64') };
const call: ToolRequest = { method: 'tools/call', params: { name: 'save_note', arguments: { text: 'hello' } } };
const session = { sessionId: 'session-1', audience: 'did:web:server.example' };
const digest = `sha256:${'a'.repeat(64)}`;

interface Made {
  readonly what: string;
  readonly request: ToolRequest;
  readonly response?: ToolResponse;
  readonly session: ProofSession;
  readonly options?: ProofOptions | InternalProofOptions;
  /** The first 32 digits of the SHA-256 of the proof 1.29.0 made, as JSON. */
  readonly by1290: string;
}

const MADE: readonly Made[] = [
  { what: 'a request alone', request: call, session, by1290: '9152d07beb764569b1221b4c9d50910a' },
  {
    what: 'a request and its response',
    request: call,
    response: { data: [{ type: 'text', text: 'saved' }] },
    session,
    options: { scopeId: 'notes:write', delegationRef: 'urn:uuid:1', clientDid: 'did:web:client.example', outcome: 'allowed' },
    by1290: '0f06b1faaef3afc131e1900cc98ef1a2',
  },
  {
    what: 'a whole result, for an audience alone',
    request: call,
    response: { data: { content: [], _meta: { trace: 1 } } },
    session: { audience: session.audience },
    options: { profile: RESPONSE_PROOF_PROFILE_ENVELOPE, requestProofDigest: digest },
    by1290: 'f78603c79557c16784ef6f5c652e6d9b',
  },
  {
    what: 'options a proof does not take',
    request: call,
    session,
    options: { outcome: 'denied', reason: 'no grant', scopeId: '', nonce: 'mine', prf: 'mine', responseHash: digest, other: 1 } as ProofOptions,
    by1290: '80ecf4eff44d0910b43c5c36b15ba969',
  },
  {
    what: 'a hash and a header the library gives',
    request: { method: 'none' },
    session,
    options: { [PRECOMPUTED_REQUEST_HASH]: digest, [PROTECTED_HEADER_PARAMETERS]: { alg: 'none', kid: 'did:web:other.example#key-1', dlg: 'none' } },
    by1290: '7f6a22b4072ee3926c94ce7fe739d36d',
  },
];

const digestOf = (proof: unknown): string => createHash('sha256').update(JSON.stringify(proof)).digest('hex').slice(0, 32);

beforeEach(() => void vi.useFakeTimers({ now: 1_800_000_000_000, toFake: ['Date'] }));
afterEach(() => void vi.useRealTimers());

describe('generateDetachedProof', () => {
  it.each(MADE)('signs $what as ProofGenerator does, and as 1.29.0 did', async ({ request, response, session: at, options, by1290 }) => {
    const alone = await generateDetachedProof({ identity: signer, crypto, request, response, session: at, options });
    const byClass = await new ProofGenerator({ ...signer, publicKey: '' }, crypto).generateProof(request, response, at, options);
    expect(alone).toEqual(byClass);
    expect([digestOf(alone), digestOf(byClass)]).toEqual([by1290, by1290]);
  });

  it('makes no proof that names neither a session nor a request proof', async () => {
    await expect(generateDetachedProof({ identity: signer, crypto, request: call, session: { audience: session.audience } }))
      .rejects.toThrow(new TypeError('A response proof names its session, or the request proof it answers (requestProofDigest)'));
  });

  it('is exported from the package and its proof entry', async () => {
    expect(root.generateDetachedProof).toBe(generateDetachedProof);
    expect((await import('../index.js')).generateDetachedProof).toBe(generateDetachedProof);
  });
});
