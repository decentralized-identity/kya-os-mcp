/**
 * `didwebvh-ts`, the DIF reference implementation of did:webvh, as the library uses it: imported
 * the first time a did:webvh DID is resolved, so a process that never meets one never loads it;
 * given the library's own Ed25519 verifier, the one every other proof of the library is checked
 * with; and read back in the library's words, which never quote what a log's server chose.
 */

import { ed25519VerifyRaw } from '../card/proof/canonical.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';

/** How a signature is checked: over `message`, under the 32-byte Ed25519 `publicKey`. */
export type Ed25519Verify = (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => Promise<boolean>;

/** What one call of `resolveDID` gives back, as far as the library reads it. */
export interface WebvhMethodResult {
  /** The document of the entry in force, or `null`. */
  readonly didDocument: unknown;
  /** The entry in force: its `versionId`, whether it is `deactivated`, and its `witness` parameter. */
  readonly didDocumentMetadata: unknown;
  /** Why the log was refused, as `error` and `message`, when it was. */
  readonly didResolutionMetadata: { readonly error?: string; readonly message?: unknown };
}

/**
 * The calls of `didwebvh-ts`, pinned at exactly 3.2.1 in package.json, that the library makes, and
 * nothing else of it: named here, not taken from the package's types, so no declaration the library
 * publishes names a package a consumer may not have installed. {@link logRefusal} names the check a
 * log fails by the package's words, and `keptWitnessFile` (`./did-webvh-witness`) checks witness
 * proofs as the package does before it hands the package the file. A bump of the version needs
 * `__tests__/didwebvh-ts-contract.test.ts` green, which drives the package into each of those words
 * and pins what the witness check assumes of it, and `keptWitnessFile` read again against the
 * package's `verifyWitnessProofs`.
 */
export interface WebvhMethod {
  resolveDID(
    did: string,
    options: { readonly fetch: (input: string) => Promise<Response>; readonly verifier: { readonly verify: Ed25519Verify }; readonly versionTime?: Date },
  ): Promise<WebvhMethodResult>;
  didWebvhToHttps(did: string): string;
  multibaseDecode(value: string): { readonly bytes: Uint8Array };
  prepareDataForSigning(document: unknown, proof: never): Promise<Uint8Array>;
}

let loading: Promise<WebvhMethod> | undefined;

/**
 * `didwebvh-ts`, imported the first time a did:webvh DID is resolved. A failed import is forgotten,
 * so the next resolution tries it again.
 */
export function didwebvh(): Promise<WebvhMethod> {
  loading ??= import('didwebvh-ts').then(
    (method): WebvhMethod => method,
    (error: unknown) => {
      loading = undefined;
      throw error;
    },
  );
  return loading;
}

/**
 * The Ed25519 verifier `didwebvh-ts` checks each entry proof and witness proof with: the library's
 * own, WebCrypto with a small-order key refused, given the 32-byte key the proof's `did:key` names.
 */
export const LIBRARY_ED25519 = {
  verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<boolean> =>
    ed25519VerifyRaw({ kty: 'OKP', crv: 'Ed25519', x: base64urlEncodeFromBytes(publicKey) }, signature, message),
};

/**
 * Why `didwebvh-ts` refused the log, in the library's words, from the words it refused it with,
 * which may quote what the log's server chose and so go only to the log. The first that matches
 * names the check; anything else is a log that fails verification.
 */
const LOG_CHECKS: ReadonlyArray<readonly [RegExp, string]> = [
  [/SCID in state\.id .* does not match SCID in log/, "an entry's id names another SCID than its log's"],
  [/does not match SCID in log/, "the SCID the DID names is not its log's SCID"],
  [/\bSCID\b/, 'its first entry does not hash to the SCID the DID names'],
  [/Hash chain broken/, 'an entry does not hash to its versionId from the entry before it'],
  [/not authorized to update/, 'an entry is signed by a key that is not an update key in force'],
  [/failed verification/, "an entry's proof does not verify"],
  [/nextKeyHashes/, 'an entry names update keys the entry before it did not commit to'],
  [/Witness threshold not met/, 'an entry lacks the witness approvals its threshold requires'],
  [/does not match state\.id/, 'no entry of its log names the DID as its id'],
  [/follows a deactivation entry/, 'an entry follows the entry that deactivated it'],
  [/versionTime/, "an entry's versionTime is not after the one before it, or is in the future"],
];

/** Why `didwebvh-ts` found no entry in force at a signing time before the log's first entry. */
const NONE_IN_FORCE = /version selector did not match/;

/**
 * Whether `didwebvh-ts`, in `words`, found no entry in force at the signing time, which it says only
 * once it has walked and checked the whole log: the log verified, and only that signing time is
 * refused.
 */
export function noEntryInForce(words: string): boolean {
  return NONE_IN_FORCE.test(words);
}

/**
 * The reason a log `didwebvh-ts` refused with `words` fails for, or why it holds no entry in force at
 * the signing time. Exported for the contract test of the library's words
 * (`__tests__/didwebvh-ts-contract.test.ts`), not from the package.
 */
export function logRefusal(words: string): string {
  if (noEntryInForce(words)) return 'no entry of its log was in force when the evidence was signed';
  const check = LOG_CHECKS.find(([pattern]) => pattern.test(words));
  return `its log fails verification: ${check === undefined ? 'a check of the did:webvh method fails' : check[1]}`;
}

/** The lines of `logText` as `didwebvh-ts` reads them, one entry each: the text trimmed, split at each line feed. */
export function linesOf(logText: string): string[] {
  return logText.trim().split('\n');
}

/** The `versionId` of each entry of `logText`, a log `didwebvh-ts` has verified, first to last. */
export function versionIdsOf(logText: string): string[] {
  return linesOf(logText).map((line) => String((JSON.parse(line) as { versionId?: unknown }).versionId));
}
