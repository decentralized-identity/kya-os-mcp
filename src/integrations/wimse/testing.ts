/**
 * `@kya-os/mcp/wimse/testing`: a workload's side of a WIMSE call, in process.
 *
 * A test trust domain (`@kya-os/mcp/spiffe/testing`) issues the WIT; {@link signWorkloadProof}
 * signs the WPT a workload sends with it, with the key the WIT confirms, and
 * {@link presentWorkloadProof} makes the whole presentation an enforcement point is handed. They
 * exist so a test, an example or a demo can run a call in one process, against the real verifier.
 * Nothing here is for production.
 */

import { datingInstant } from '../../utils/instant.js';
import { functionOption } from '../../utils/function-option.js';
import { DEFAULT_PROOF_TTL_SEC, proofClaims, randomJti, signProof, type HeldWit } from './present.js';
import type { PresentedWorkloadProof } from './workload-proof.js';

/**
 * A WIT and the key it confirms, as the workload it was issued to holds them: what a test trust
 * domain's `issueWit` gives, and what `holdWit` of `@kya-os/mcp/wimse` makes of the Workload API's
 * WIT-SVID answer.
 */
export type { HeldWit };

/** What a workload's proof binds. */
export interface TestProofInput {
  /** The target URI of the request, e.g. `https://gateway.prod.example/mcp`: its query and fragment are left out of `aud`. */
  target: string;
  /** The request's method, stated as `htm` when it is given. */
  method?: string;
  /** The request's transaction token, bound as `tth`. */
  transactionToken?: string;
  /** Other tokens the request carries, by header field name, bound as `oth`. */
  otherTokens?: Readonly<Record<string, string>>;
  /** Lifetime in seconds (default 60). */
  ttlSec?: number;
  /** The proof's `jti` (default 128 random bits). */
  jti?: string;
  /** Claims set over those signed, for a test of a proof a workload should not have made: one set to `undefined` is left out. */
  claims?: Record<string, unknown>;
  /** Header parameters set over those signed, for the same. */
  header?: Record<string, unknown>;
}

/** Options for {@link signWorkloadProof} and {@link presentWorkloadProof}. */
export interface TestProofOptions {
  /** Clock in epoch milliseconds (default `Date.now`). */
  now?: () => number;
}

/**
 * The WPT the holder of `wit` sends with a request, signed with the key `wit` confirms: the proof
 * `signWorkloadProof` of `@kya-os/mcp/wimse` makes, with nothing of the input checked, and with
 * whatever claims and header parameters a test sets over it.
 *
 * @throws {TypeError} when `now` is given and is not a function.
 * @throws {RangeError} when the clock throws or gives no instant: the proof is dated by it.
 */
export async function signWorkloadProof(wit: HeldWit, input: TestProofInput, options: TestProofOptions = {}): Promise<string> {
  functionOption('now', options.now, { optional: true });
  const issuedAt = Math.floor(datingInstant(options.now ?? Date.now, 'a test WPT') / 1000);
  const claims = { ...(await proofClaims(wit.token, input, issuedAt + (input.ttlSec ?? DEFAULT_PROOF_TTL_SEC), input.jti ?? randomJti())), ...input.claims };
  // A claim or header parameter set to `undefined` is left out of what is signed.
  return signProof(wit, claims, input.header);
}

/**
 * The presentation of `wit`, with a proof for a request to `input.target` by `input.method`, as
 * an enforcement point is handed it: what `readWorkloadProof` reads from the request.
 *
 * @throws as {@link signWorkloadProof} does.
 */
export async function presentWorkloadProof(
  wit: HeldWit,
  input: TestProofInput & { method: string },
  options: TestProofOptions = {},
): Promise<PresentedWorkloadProof> {
  const proof = await signWorkloadProof(wit, input, options);
  return {
    wit: wit.token,
    proof,
    request: {
      method: input.method,
      path: new URL(input.target).pathname,
      ...(input.transactionToken !== undefined ? { transactionToken: input.transactionToken } : {}),
      ...(input.otherTokens !== undefined ? { otherTokens: Object.fromEntries(Object.entries(input.otherTokens).map(([name, value]) => [name.toLowerCase(), value])) } : {}),
    },
  };
}
