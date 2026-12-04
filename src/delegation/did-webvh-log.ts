/**
 * Resolving a did:webvh DID from its log (SPEC-ENTITY-CARD.md §5.5), through the DIF reference
 * implementation of the method, `didwebvh-ts`, which this module adapts to the library's own reads.
 *
 * The log, `did.jsonl`, is read through the reader the caller gives, which is the library's own
 * read: SafeFetch for Card resolution, the private-network rule and the bounded reader for a DID
 * resolver. `didwebvh-ts` asks for the log, and for the witness file `did-witness.json` when an
 * entry names witnesses, through the `fetch` this module hands it, which reads each through that
 * reader, so no read of a did:webvh resolution is made any other way. Each line of the log is held
 * to the shape limits of a DID document's JSON (SPEC.md §4.4.2) before it is parsed.
 *
 * `didwebvh-ts` then checks the log: that its first entry hashes to the SCID the DID names, that each
 * entry's hash chains from the entry before it, that each entry's proof verifies under an update key
 * in force when it was made, and its version times, pre-rotation commitments, witness approvals and
 * deactivation. Its Ed25519 checks run through the library's own verifier, the one every other
 * proof of the library is checked with. A log that fails any check refuses the DID, even where an
 * earlier entry would have resolved.
 *
 * A log whose checks hold is then held to the last version the verifier has seen of the DID's log
 * (`./did-webvh-seen`), and its own last version kept, before anything else is decided of the DID:
 * so a log whose last entry deactivates the DID, or that the policy refuses, is a version seen, and
 * the log from before it is refused as a rollback. A DID whose entry in force is deactivated, or
 * whose document names another DID, is refused next; so is one whose entry in force names no
 * witnesses, where the policy requires them.
 *
 * `didwebvh-ts` is imported the first time a did:webvh DID is resolved, so a process that never
 * meets one never loads it; where it cannot be loaded, every did:webvh DID is refused and the
 * reason says why.
 */

import type { DIDDocument } from './vc-verifier.types.js';
import { logger } from '../logging/index.js';
import { ed25519VerifyRaw } from '../card/proof/canonical.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { checkJsonTokens } from '../utils/json-preflight.js';
import { loggedWords } from '../utils/thrown-words.js';
import { admitParsedDidDocument } from './did-document-walk.js';
import { DID_DOCUMENT_JSON } from './did-resource-policy.js';
import { hasIdTypeAndController } from './verification-method-shape.js';
import { describeOptionValue } from '../utils/describe-value.js';
import { sharedWebvhVersionsSeen, webvhVersionStoreOption, type WebvhVersionStore } from './did-webvh-seen.js';

type Didwebvh = typeof import('didwebvh-ts');

/** Reads the body of one https URL a did:webvh resolution asks for, as text; throws why it could not. */
export type WebvhRead = (url: string) => Promise<string>;

/**
 * What a verifier holds every did:webvh DID it resolves to beyond the log's own checks
 * (SPEC-ENTITY-CARD.md §5.5): the option `didWebvh` of `RuntimeFetchProvider`, of the delegation
 * gate and of `resolveCard`, and the options of `DidWebvhResolver`.
 */
export interface DidWebvhPolicy {
  /**
   * Refuse a DID whose entry in force names no witnesses, or a threshold below 1. Default `false`:
   * witnesses are optional, and a log that names them is held to their approvals either way. Any
   * value but a boolean throws a `TypeError` naming the option.
   */
  readonly requireWitnesses?: boolean;
  /**
   * Where the last version of each log seen is kept, so that no log older than one seen is taken.
   * Default: the store every verifier of the process shares, `sharedWebvhVersionsSeen()`. Pass one
   * backed by storage that outlives the process to keep the versions across restarts and share them
   * between processes. Anything but an object with `admit` and `lastSeen` methods throws a
   * `TypeError` naming the option.
   */
  readonly versionsSeen?: WebvhVersionStore;
}

/** What one resolution of a did:webvh DID is asked beyond its verifier's policy. */
export interface DidWebvhResolveOptions {
  /**
   * The instant the evidence being verified was signed, for evidence verified after that instant:
   * the DID resolves to the entry of its log in force then, so a key the log has since rotated out
   * still verifies what it signed while it was in force, and verifies nothing signed after. Omitted,
   * the DID resolves to the log's last entry, as a live request is verified. It must be an instant
   * the verifier trusts, such as when it recorded the evidence, and never one the evidence states
   * alone, which whoever holds a rotated-out key can state as they please. A value that is not a
   * `Date` holding an instant throws a `TypeError`.
   */
  readonly signedAt?: Date;
}

/** What {@link resolveWebvhLog} holds a DID to: a verifier's policy, its store given, and the signing time of one resolution. */
export interface WebvhLogOptions extends DidWebvhResolveOptions {
  readonly requireWitnesses?: boolean;
  readonly versionsSeen: WebvhVersionStore;
}

/** A verifier's {@link DidWebvhPolicy} once read: its witness policy, and its store, the shared one where it names none. */
export interface ReadDidWebvhPolicy {
  readonly requireWitnesses?: boolean;
  readonly versionsSeen: WebvhVersionStore;
}

/**
 * `value`, the {@link DidWebvhPolicy} whose members are named `${prefix}requireWitnesses` and
 * `${prefix}versionsSeen`, read: its store, or the process's when it names none. Throws a
 * `TypeError` naming the member it cannot read.
 */
export function readDidWebvhPolicy(value: DidWebvhPolicy | undefined, prefix: string): ReadDidWebvhPolicy {
  if (value !== undefined && (typeof value !== 'object' || value === null)) {
    throw new TypeError(`[kya-os] ${prefix.replace(/\.$/, '')} must be an object (got ${describeOptionValue(value)})`);
  }
  const requireWitnesses: unknown = value?.requireWitnesses;
  if (requireWitnesses !== undefined && typeof requireWitnesses !== 'boolean') {
    throw new TypeError(`[kya-os] ${prefix}requireWitnesses must be a boolean (got ${describeOptionValue(requireWitnesses)})`);
  }
  const versionsSeen = webvhVersionStoreOption(value?.versionsSeen, `${prefix}versionsSeen`) ?? sharedWebvhVersionsSeen();
  return { ...(requireWitnesses === undefined ? {} : { requireWitnesses }), versionsSeen };
}

/** `value` as the option `signedAt`: a `Date` that holds an instant, copied, or `undefined`; a `TypeError` otherwise. */
export function signedAtOption(value: unknown): Date | undefined {
  if (value === undefined) return undefined;
  if (value instanceof Date && Number.isFinite(value.getTime())) return new Date(value.getTime());
  throw new TypeError(`[kya-os] DidWebvhResolveOptions.signedAt must be a Date that holds an instant (got ${describeOptionValue(value)})`);
}

/** Why a did:webvh DID did not resolve. */
export interface WebvhLogFailure {
  /**
   * `read`: a read of the log or the witness file failed, with `error` the read's error; `refused`:
   * the log, the document or the policy refuses the DID; `unavailable`: `didwebvh-ts` could not be
   * loaded, or the store of the versions seen failed.
   */
  readonly kind: 'read' | 'refused' | 'unavailable';
  /** What refused the DID, in the library's words; it quotes nothing the log's server chose. */
  readonly reason: string;
  /** The URL whose read failed, for `read`, and otherwise the log's URL, once it was asked for. */
  readonly url?: string;
  /** The read's error, for `read`. */
  readonly error?: unknown;
}

/** What resolving a did:webvh DID from its log came to. */
export type WebvhLogResolution =
  | {
      readonly ok: true;
      /** The DID document of the entry in force, walked and frozen. */
      readonly document: DIDDocument;
      /** The document's compact JSON in UTF-8 bytes, as the walk measured it. */
      readonly bytes: number;
      /** The `versionId` of each entry of the log, first to last: the log's last version is the last. */
      readonly versionIds: readonly string[];
      /** The URL the log was read from. */
      readonly logUrl: string;
    }
  | { readonly ok: false; readonly failure: WebvhLogFailure };

let loading: Promise<Didwebvh> | undefined;

/**
 * `didwebvh-ts`, imported the first time a did:webvh DID is resolved. A failed import is forgotten,
 * so the next resolution tries it again.
 */
function didwebvh(): Promise<Didwebvh> {
  loading ??= import('didwebvh-ts').catch((error: unknown) => {
    loading = undefined;
    throw error;
  });
  return loading;
}

/**
 * The Ed25519 verifier `didwebvh-ts` checks each entry proof and witness proof with: the library's
 * own, WebCrypto with a small-order key refused, given the 32-byte key the proof's `did:key` names.
 */
const LIBRARY_ED25519 = {
  verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<boolean> =>
    ed25519VerifyRaw({ kty: 'OKP', crv: 'Ed25519', x: base64urlEncodeFromBytes(publicKey) }, signature, message),
};

/** The file of a did:webvh DID's log, at its location or under `/.well-known` for a bare host. */
const LOG_FILE = '/did.jsonl';

/**
 * Why `didwebvh-ts` refused the log, in the library's words, from the words it refused it with,
 * which may quote what the log's server chose and so go only to the log. The first that matches
 * names the check; anything else is a log that fails verification.
 */
const LOG_CHECKS: ReadonlyArray<readonly [RegExp, string]> = [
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

/** The reason a log `didwebvh-ts` refused with `words` fails for, or why it holds no entry in force at the signing time. */
function logRefusal(words: string): string {
  if (NONE_IN_FORCE.test(words)) return 'no entry of its log was in force when the evidence was signed';
  const check = LOG_CHECKS.find(([pattern]) => pattern.test(words));
  return `its log fails verification: ${check === undefined ? 'a check of the did:webvh method fails' : check[1]}`;
}

/** Hold each line of a log, and a witness file whole, to the shape limits of a DID document's JSON. */
function checkShape(text: string, isLog: boolean): void {
  for (const line of isLog ? text.split('\n') : [text]) checkJsonTokens(line, DID_DOCUMENT_JSON);
}

/** The `versionId` of each entry of `logText`, a log `didwebvh-ts` has verified, first to last. */
function versionIdsOf(logText: string): string[] {
  return logText
    .trim()
    .split('\n')
    .map((line) => String((JSON.parse(line) as { versionId?: unknown }).versionId));
}

/** The 1-based number of `versionId`, as `n-hash` writes it, or `NaN`. */
function versionNumberOf(versionId: unknown): number {
  return typeof versionId === 'string' ? Number(versionId.slice(0, versionId.indexOf('-'))) : Number.NaN;
}

/**
 * The number of the log's entry that deactivated the DID, the first entry whose parameters say
 * `deactivated: true`, or `undefined` when none does. In a log whose checks hold it is the last.
 */
function deactivationNumberOf(logText: string): number | undefined {
  const lines = logText.trim().split('\n');
  const index = lines.findIndex((line) => {
    const parameters = (JSON.parse(line) as { parameters?: { deactivated?: unknown } }).parameters;
    return parameters?.deactivated === true;
  });
  return index === -1 ? undefined : index + 1;
}

/** Whether the witness metadata of the entry in force names witnesses and a threshold of 1 or more. */
function namesWitnesses(witness: unknown): boolean {
  if (typeof witness !== 'object' || witness === null) return false;
  const { witnesses, threshold } = witness as { witnesses?: unknown; threshold?: unknown };
  const required = Number(threshold);
  return Array.isArray(witnesses) && witnesses.length > 0 && Number.isInteger(required) && required >= 1;
}

/** Whether `document` states its `verificationMethod`, when it states one, as methods each with an `id`, a `type` and a `controller`. */
function hasWellFormedMethods(document: DIDDocument): boolean {
  const methods: unknown = (document as unknown as Record<string, unknown>)['verificationMethod'];
  return methods === undefined || (Array.isArray(methods) && methods.every((method) => hasIdTypeAndController(method)));
}

/**
 * Resolve `did`, a did:webvh DID, from its log, read through `read`, under `policy`: the document of
 * the log's last entry, or of the entry in force at `policy.signedAt`, once the whole log verifies
 * and reaches the last version of the log `policy.versionsSeen` keeps, which it then keeps. Never
 * throws: every failure is a {@link WebvhLogFailure}.
 */
export async function resolveWebvhLog(did: string, read: WebvhRead, policy: WebvhLogOptions): Promise<WebvhLogResolution> {
  let method: Didwebvh;
  try {
    method = await didwebvh();
  } catch (error) {
    logger.debug(`[did:webvh] didwebvh-ts could not be loaded: ${loggedWords(error)}`);
    return refused('unavailable', 'resolving a did:webvh DID needs the didwebvh-ts package, which could not be loaded');
  }

  let logUrl: string | undefined;
  let logText: string | undefined;
  let failure: WebvhLogFailure | undefined;
  const fetch = async (input: string): Promise<Response> => {
    const url = String(input);
    const isLog = url.endsWith(LOG_FILE);
    if (isLog) logUrl = url;
    if (!url.startsWith('https://')) {
      failure ??= { kind: 'refused', reason: 'its log would be read from a URL that is not https', url };
      throw new Error(failure.reason);
    }
    let text: string;
    try {
      text = await read(url);
    } catch (error) {
      failure ??= { kind: 'read', reason: `its ${isLog ? 'log' : 'witness file'} could not be read`, url, error };
      throw error;
    }
    try {
      checkShape(text, isLog);
    } catch (error) {
      failure ??= { kind: 'refused', reason: `its ${isLog ? 'log' : 'witness file'} is refused: ${(error as Error).message}`, url };
      throw error;
    }
    if (isLog) logText = text;
    return new Response(text, { status: 200 });
  };

  let result: Awaited<ReturnType<Didwebvh['resolveDID']>>;
  try {
    result = await method.resolveDID(did, {
      fetch,
      verifier: LIBRARY_ED25519,
      ...(policy.signedAt !== undefined ? { versionTime: policy.signedAt } : {}),
    });
  } catch (error) {
    logger.debug(`[did:webvh] Resolving ${did} threw: ${loggedWords(error)}`);
    return { ok: false, failure: failure ?? { kind: 'refused', reason: logRefusal(''), ...(logUrl ? { url: logUrl } : {}) } };
  }
  if (failure !== undefined) return { ok: false, failure };

  const words = result.didResolutionMetadata.error;
  if (words !== undefined || logText === undefined || logUrl === undefined) {
    const message = String(result.didResolutionMetadata.message ?? words ?? 'no log was read');
    logger.debug(`[did:webvh] The log of ${did} is refused: ${message}`);
    return refused('refused', logRefusal(message), logUrl);
  }

  const versionIds = versionIdsOf(logText);
  const deactivatedAt = deactivationNumberOf(logText);
  // Kept before anything else is decided, so a deactivation or a refusal is a version seen.
  let older: string | undefined;
  try {
    older = await policy.versionsSeen.admit(did, { versionIds, deactivated: deactivatedAt !== undefined });
  } catch (error) {
    logger.warn(`[kya-os] The store of the did:webvh versions seen failed for ${did}: ${loggedWords(error)}`);
    return refused('unavailable', 'the store of the versions of did:webvh logs this verifier has seen failed; its error is logged', logUrl);
  }
  if (older !== undefined) {
    logger.debug(`[did:webvh] The log of ${did} ${older}`);
    return refused('refused', `its log ${older}`, logUrl);
  }

  const document = result.didDocument;
  const metadata = result.didDocumentMetadata as Record<string, unknown>;
  const inForce = versionNumberOf(metadata['versionId']);
  if (document === null || (metadata['deactivated'] === true && deactivatedAt !== undefined && !(inForce < deactivatedAt))) {
    return refused('refused', policy.signedAt === undefined ? 'it is deactivated' : 'it was deactivated when the evidence was signed', logUrl);
  }
  if (policy.requireWitnesses === true && !namesWitnesses(metadata['witness'])) {
    return refused('refused', 'its entry in force names no witnesses, and the verifier requires them', logUrl);
  }
  const measure = admitParsedDidDocument(document);
  if (!measure.ok) return refused('refused', `its document is refused: ${measure.reason}`, logUrl);
  if (measure.document.id !== did) return refused('refused', 'its document names another DID as its id', logUrl);
  if (!hasWellFormedMethods(measure.document)) {
    return refused('refused', 'its document has a verification method without an id, a type and a controller', logUrl);
  }
  return { ok: true, document: measure.document, bytes: measure.bytes, versionIds, logUrl };
}

/** A failure of `kind` for `reason`, at `url` when there is one. */
function refused(kind: WebvhLogFailure['kind'], reason: string, url?: string): WebvhLogResolution {
  return { ok: false, failure: { kind, reason, ...(url !== undefined ? { url } : {}) } };
}
