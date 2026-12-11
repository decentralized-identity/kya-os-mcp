/**
 * KYA-OS Entity Card: the server's response proof for one call (`createResponseProofSigner`).
 *
 * The Card form has no session (SPEC-ENTITY-CARD §8): every request carries its own proof,
 * `org.kya-os/proof.v1`, under `_meta['org.kya-os/request-proof']`. A session response proof
 * (SPEC.md §7.2) names the session it belongs to, so until now a Card server had nothing to sign
 * one with. The response proof signed here names the request proof it answers instead
 * (`requestProofDigest`, SPEC.md §7.8): the one call it answers, where the request hash names
 * every call with the same tool and arguments. The caller holds it to the request proof it sent
 * (`ExpectedContent.requestProof` of `ProofVerifier.verifyProof`).
 *
 * This sits beside `requireProof`, which checks the request proof on the way in: the server
 * runs the call, then signs its response proof over the result, naming the request proof the
 * guard's pass carries (`verified`). A response proof for an allowed call names no other request
 * proof: one read from the call and never verified could be copied from another caller's call, and
 * that caller would take the response proof as its own (SPEC.md §7.8). It signs a refusal's too,
 * with its `outcome`, naming the request proof the call carried as evidence.
 */

import { digestDelegationChain, type ReceivedCredential } from '../delegation/chain-digest.js';
import { delegationRefOf } from '../delegation/delegation-ref.js';
import { NoSignedFormError } from '../delegation/signed-form.js';
import { coveredRequest } from '../proof/covered-request.js';
import {
  ProofGenerator,
  RESPONSE_PROOF_PROFILE_BODY,
  type ProofAgentIdentity,
  type ProofOptions,
  type ResponseProofProfile,
  type ToolRequest,
  type ToolResponse,
} from '../proof/generator.js';
import { requestProofDigest } from '../proof/request-proof-digest.js';
import type { CryptoProvider } from '../providers/base.js';
import { WebCryptoProvider } from '../providers/web-crypto.js';
import type { DetachedProof } from '../types/protocol.js';
import { sameCanonicalJson } from '../utils/canonical-json.js';
import { isRecord } from '../utils/guards.js';
import { readCardProof, type ProofGateResult } from './middleware.js';

/** Options for {@link createResponseProofSigner}. */
export interface ResponseProofSignerOptions {
  /** The server's signing identity: its DID, key id and Ed25519 key. */
  identity: ProofAgentIdentity;
  /** The crypto the response proofs are signed with. Default: WebCrypto. */
  crypto?: CryptoProvider;
  /**
   * Sign, on every response proof, the request proof the call carried (`requestProofDigest`) and
   * the delegation chain it presented, when one is given (`delegationChainDigest`, with the
   * `delegationRef` of its last credential) (SPEC.md §7.8). A
   * response proof that names its request proof needs no session, which is what lets a Card server
   * sign one at all.
   *
   * Default `false` for the 1.x line, as on the session middleware (`bindResponseProofs`): a
   * verifier that predates a claim rejects a proof that signs it, so a response proof then names
   * the call's session instead (`CardResponseProofCall.sessionId`), and only a server that has one
   * can sign it. Turn it on once the verifiers of your response proofs know both claims. The
   * default becomes `true` at 2.0.0 (DEPRECATIONS.md). Any value but a boolean throws a `TypeError`.
   */
  bindResponseProofs?: boolean;
  /** Response-proof profile the response proofs are bound under (SPEC.md §7.3). Default: the body profile. */
  profile?: ResponseProofProfile;
}

/** The pass `requireProof` gave a call: the request proof it verified, with its principal. */
export type CardProofPass = Extract<ProofGateResult, { ok: true }>;

/** What every response proof binds: the call, what it returned, the chain it presented, its session. */
interface CardResponseProofCallBase {
  /**
   * The call as it arrived: `{ method, params }`, its request proof in `params._meta`. The response
   * proof binds the request SPEC.md §7.3 covers, without `params._meta` and, for a `tools/call`,
   * without the `_kyaos*` arguments. A caller verifies the response proof of a `tools/call` with
   * the call it sent; for another method, with the call without its `params._meta`.
   */
  request: ToolRequest;
  /**
   * The result the client receives, as `{ data }`: its `content` array under the body profile, the
   * whole result under the envelope profile. Leave it out of a denial or a step-up, which bind no
   * response (SPEC.md §7.4).
   */
  response?: ToolResponse;
  /**
   * The delegation chain the call presented, root first, each credential in the form it arrived
   * in: on an allowed call, the chain that authorized it; on a refusal, the credentials examined.
   * Signed as `delegationChainDigest` under `bindResponseProofs`, with the `delegationRef` of its
   * last credential where that shows an id; a chain with no signed form has no digest.
   */
  delegationChain?: readonly ReceivedCredential[];
  /** The session the call belongs to, where the server has one. Required unless `bindResponseProofs`. */
  sessionId?: string;
  /** Scope under which the call was made. */
  scopeId?: string;
}

/** A call the server allowed and ran. */
export interface AllowedCardResponseProofCall extends CardResponseProofCallBase {
  /** Left out, or `allowed`. */
  outcome?: 'allowed';
  /**
   * The pass `requireProof` gave this call. Under `bindResponseProofs` the response proof names
   * the request proof it carries (`verified.requestProof`): on an allowed call a response proof
   * names a request proof only when the server verified it as the call's own (SPEC.md §7.8).
   * Required under `bindResponseProofs` unless `sessionId` names the call, and then the response
   * proof names the session alone. Its request proof must be the one `request` carries in
   * `params._meta`, so the pass of another call, even one with the same tool and arguments, is refused.
   */
  verified?: CardProofPass;
  /**
   * Not taken on an allowed call, and a `TypeError` when given: a request proof read from the call
   * and not verified could be another call's. Pass the guard's pass as `verified`.
   */
  requestProof?: never;
  reason?: never;
}

/** A call the server refused or challenged, and did not run. */
export interface RefusedCardResponseProofCall extends CardResponseProofCallBase {
  /** The outcome of the call. */
  outcome: Exclude<NonNullable<ProofOptions['outcome']>, 'allowed'>;
  /** Why. */
  reason?: string;
  /**
   * The request proof the call carried, as read from it (`readCardProof`), whether or not it
   * verified. The response proof names it as evidence of what the server was shown, never a
   * statement that it is valid. One with no signed form is named by no response proof.
   */
  requestProof?: unknown;
  /** Not taken on a refusal, and a `TypeError` when given: pass the request proof as `requestProof`. */
  verified?: never;
}

/** One call, as the server answered it: allowed, with the guard's pass, or refused. */
export type CardResponseProofCall = AllowedCardResponseProofCall | RefusedCardResponseProofCall;

/** Signs the server's response proofs. */
export interface ResponseProofSigner {
  /**
   * The response proof for `call`: a detached response proof (SPEC.md §7.2) signed by the server's
   * identity, its audience the server's own DID, which a verified Card request proof names as its
   * audience. Attach it to the result under `_meta['org.kya-os/response-proof']`.
   *
   * @throws {NoSignedFormError} under `bindResponseProofs`, for a call whose request proof has no
   *   signed form and that names no session: such a response proof would name no call.
   * @throws {TypeError} for an allowed call given a raw `requestProof`, or a `verified` that is not
   *   a pass of `requireProof` or whose request proof is not the one `request` carries; under `bindResponseProofs`, for an allowed call given no pass and no
   *   `sessionId`; for a refusal given `verified`; and without `bindResponseProofs`, for a call that
   *   names no session, or that gives a `delegationChain`, which only `bindResponseProofs` signs.
   */
  sign(call: CardResponseProofCall): Promise<DetachedProof>;
}

/**
 * Build the response proof signer of a Card server. See {@link ResponseProofSigner.sign}.
 *
 * @throws {TypeError} for a `bindResponseProofs` that is not a boolean.
 */
export function createResponseProofSigner(options: ResponseProofSignerOptions): ResponseProofSigner {
  const bindResponseProofs = options.bindResponseProofs ?? false;
  if (typeof bindResponseProofs !== 'boolean') {
    throw new TypeError('[kya-os] createResponseProofSigner: bindResponseProofs must be true or false');
  }
  const crypto = options.crypto ?? new WebCryptoProvider();
  const generator = new ProofGenerator(options.identity, crypto);
  const hash = (bytes: Uint8Array): Promise<string> => crypto.hash(bytes);
  const profile = options.profile ?? RESPONSE_PROOF_PROFILE_BODY;

  /** A digest of `value`, or undefined for one with no signed form, which no response proof names. */
  async function digestOrNone(digest: () => Promise<string>): Promise<string | undefined> {
    try {
      return await digest();
    } catch (error) {
      if (error instanceof NoSignedFormError) return undefined;
      throw error;
    }
  }

  return {
    async sign(call) {
      const { sessionId } = call;
      const carried = requestProofOf(call, bindResponseProofs);
      if (!bindResponseProofs) {
        if (sessionId === undefined) {
          throw new TypeError(
            '[kya-os] createResponseProofSigner: a response proof names the call\'s session, unless bindResponseProofs names its request proof',
          );
        }
        if (call.delegationChain !== undefined) {
          throw new TypeError('[kya-os] createResponseProofSigner: a delegationChain is signed only under bindResponseProofs');
        }
      }
      const named = bindResponseProofs ? await digestOrNone(() => requestProofDigest(carried, hash)) : undefined;
      if (bindResponseProofs && named === undefined && sessionId === undefined) {
        throw new NoSignedFormError(
          'The request proof has no signed form, so a response proof that names no session would name no call',
        );
      }
      const chain = call.delegationChain;
      const presented = bindResponseProofs && chain !== undefined && chain.length > 0 ? chain : undefined;
      const chainDigest =
        presented === undefined ? undefined : await digestOrNone(async () => (await digestDelegationChain(presented, hash)).chain);
      const delegationRef = presented === undefined ? undefined : await delegationRefOf(presented[presented.length - 1], hash);
      return generator.generateProof(
        coveredRequest(call.request),
        call.response,
        { audience: options.identity.did, ...(sessionId === undefined ? {} : { sessionId }) },
        {
          ...(call.scopeId === undefined ? {} : { scopeId: call.scopeId }),
          ...(named === undefined ? {} : { requestProofDigest: named }),
          ...(delegationRef === undefined ? {} : { delegationRef }),
          ...(chainDigest === undefined ? {} : { delegationChainDigest: chainDigest }),
          ...(call.outcome === undefined ? {} : { outcome: call.outcome }),
          ...(call.reason === undefined ? {} : { reason: call.reason }),
          profile,
        },
      );
    },
  };
}

/**
 * The request proof a response proof for `call` may name: on an allowed call, the one
 * `requireProof` verified, from its pass, and on any other outcome the one the call carried, as
 * evidence.
 *
 * @throws {TypeError} for a call of the wrong shape, as {@link ResponseProofSigner.sign} lists.
 */
function requestProofOf(call: CardResponseProofCall, bindResponseProofs: boolean): unknown {
  const given = call as { outcome?: unknown; requestProof?: unknown; verified?: unknown; sessionId?: unknown };
  if (given.outcome !== undefined && given.outcome !== 'allowed') {
    if (given.verified !== undefined) {
      throw new TypeError(
        '[kya-os] createResponseProofSigner: a refusal names the request proof the call carried, as requestProof, not a pass as verified',
      );
    }
    return given.requestProof;
  }
  if (given.requestProof !== undefined) {
    throw new TypeError(
      '[kya-os] createResponseProofSigner: an allowed call names only the request proof requireProof verified: pass its pass as verified, not a requestProof',
    );
  }
  const { verified } = given;
  if (verified === undefined) {
    if (bindResponseProofs && given.sessionId === undefined) {
      throw new TypeError(
        '[kya-os] createResponseProofSigner: an allowed call needs the pass requireProof gave it (verified), or the sessionId that names it',
      );
    }
    return undefined;
  }
  if (!isRecord(verified) || verified.ok !== true || verified.requestProof === undefined) {
    throw new TypeError('[kya-os] createResponseProofSigner: verified must be the pass requireProof gave the call');
  }
  // A pass is the guard's verdict on one call. Two calls with the same tool and arguments have the
  // same request hash but not the same request proof, whose nonce is the call's own, so a pass is
  // held to the request proof the call carries: a host that mixed up two passes would otherwise sign
  // a response proof that the other caller takes as its own.
  const request: unknown = call.request;
  const params = isRecord(request) ? request.params : undefined;
  if (!sameCanonicalJson(readCardProof(isRecord(params) ? params._meta : undefined), verified.requestProof)) {
    throw new TypeError(
      "[kya-os] createResponseProofSigner: verified must be this call's pass: its request proof is not the one the call carries in params._meta",
    );
  }
  return verified.requestProof;
}
