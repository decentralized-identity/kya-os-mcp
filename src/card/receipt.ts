/**
 * KYA-OS Entity Card: the server's receipt for one call (`createCardReceipts`).
 *
 * The Card form has no session (SPEC-ENTITY-CARD §8): every request carries its own proof,
 * `org.kya-os/proof.v1`, under `_meta['org.kya-os/request-proof']`. A session response proof
 * (SPEC.md §7.2) names the session it belongs to, so until now a Card server had nothing to sign
 * one with. A receipt is that response proof, signed by the server, naming the request proof it
 * answers instead (`requestProofDigest`, SPEC.md §7.8): the one call it answers, where the request
 * hash names every call with the same tool and arguments. The caller holds it to the request proof
 * it sent (`ExpectedContent.requestProof` of `ProofVerifier.verifyProof`).
 *
 * This sits beside `requireProof`, which checks the request proof on the way in: the server
 * runs the call, then signs its receipt over the result with the same request proof. It signs a
 * refusal's too, with its `outcome`.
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

/** Options for {@link createCardReceipts}. */
export interface CardReceiptOptions {
  /** The server's signing identity: its DID, key id and Ed25519 key. */
  identity: ProofAgentIdentity;
  /** The crypto the receipts are signed with. Default: WebCrypto. */
  crypto?: CryptoProvider;
  /**
   * Sign, on every receipt, the request proof the call carried (`requestProofDigest`) and the
   * delegation chain it presented, when one is given (`delegationChainDigest`, with the
   * `delegationRef` of its last credential) (SPEC.md §7.8). A
   * receipt that names its request proof needs no session, which is what lets a Card server sign
   * one at all.
   *
   * Default `false` for the 1.x line, as on the session middleware (`bindResponseProofs`): a
   * verifier that predates a claim rejects a proof that signs it, so a receipt then names the
   * call's session instead (`CardReceiptCall.sessionId`), and only a server that has one can sign
   * it. Turn it on once the verifiers of your receipts know both claims. The default becomes
   * `true` at 2.0.0 (DEPRECATIONS.md). Any value but a boolean throws a `TypeError`.
   */
  bindResponseProofs?: boolean;
  /** Response-proof profile the receipts are bound under (SPEC.md §7.3). Default: the body profile. */
  profile?: ResponseProofProfile;
}

/** One call, as the server answered it. */
export interface CardReceiptCall {
  /**
   * The call as it arrived: `{ method, params }`, its request proof in `params._meta`. The receipt
   * binds the request SPEC.md §7.3 covers, without `params._meta` and, for a `tools/call`, without
   * the `_kyaos*` arguments. A caller verifies a `tools/call` receipt with the call it sent; for
   * another method, with the call without its `params._meta`.
   */
  request: ToolRequest;
  /**
   * The request proof the call carried, as the guard read it (`readCardProof`). A receipt names it
   * whatever the outcome: on a refusal, as evidence of what the server was shown, never a
   * statement that it is valid. One with no signed form is named by no receipt.
   */
  requestProof: unknown;
  /**
   * The result the client receives, as `{ data }`: its `content` array under the body profile, the
   * whole result under the envelope profile. Leave it out of a denial or a step-up, which bind no
   * response (SPEC.md §7.4).
   */
  response?: ToolResponse;
  /** The outcome of a call the server did not run; left out of an allowed call. */
  outcome?: ProofOptions['outcome'];
  /** Why, on an outcome other than `allowed`. */
  reason?: string;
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

/** Signs the server's receipts. */
export interface CardReceipts {
  /**
   * The receipt for `call`: a detached response proof (SPEC.md §7.2) signed by the server's
   * identity, its audience the server's own DID, which a verified Card request proof names as its
   * audience. Attach it to the result under `_meta['org.kya-os/response-proof']`.
   *
   * @throws {NoSignedFormError} under `bindResponseProofs`, for a call whose request proof has no
   *   signed form and that names no session: such a receipt would name no call.
   * @throws {TypeError} without `bindResponseProofs`, for a call that names no session, or that
   *   gives a `delegationChain`, which only `bindResponseProofs` signs.
   */
  sign(call: CardReceiptCall): Promise<DetachedProof>;
}

/**
 * Build the receipt signer of a Card server. See {@link CardReceipts.sign}.
 *
 * @throws {TypeError} for a `bindResponseProofs` that is not a boolean.
 */
export function createCardReceipts(options: CardReceiptOptions): CardReceipts {
  const bindResponseProofs = options.bindResponseProofs ?? false;
  if (typeof bindResponseProofs !== 'boolean') {
    throw new TypeError('[kya-os] createCardReceipts: bindResponseProofs must be true or false');
  }
  const crypto = options.crypto ?? new WebCryptoProvider();
  const generator = new ProofGenerator(options.identity, crypto);
  const hash = (bytes: Uint8Array): Promise<string> => crypto.hash(bytes);
  const profile = options.profile ?? RESPONSE_PROOF_PROFILE_BODY;

  /** A digest of `value`, or undefined for one with no signed form, which no receipt names. */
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
      if (!bindResponseProofs) {
        if (sessionId === undefined) {
          throw new TypeError(
            '[kya-os] createCardReceipts: a receipt names the call\'s session, unless bindResponseProofs names its request proof',
          );
        }
        if (call.delegationChain !== undefined) {
          throw new TypeError('[kya-os] createCardReceipts: a delegationChain is signed only under bindResponseProofs');
        }
      }
      const named = bindResponseProofs ? await digestOrNone(() => requestProofDigest(call.requestProof, hash)) : undefined;
      if (bindResponseProofs && named === undefined && sessionId === undefined) {
        throw new NoSignedFormError('The request proof has no signed form, so a receipt that names no session would name no call');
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
