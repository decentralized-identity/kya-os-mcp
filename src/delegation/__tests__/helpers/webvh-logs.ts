/**
 * did:webvh logs for tests and conformance vectors, made with `didwebvh-ts` from fixed keys at
 * fixed times, so the same calls make the same bytes, and changed one check at a time.
 *
 * A key is an Ed25519 key from a seed of 32 bytes, the SHA-256 of its label. A log is made with
 * `createDID` and `updateDID` and served as `did.jsonl`, one entry per line. The changes each
 * break one check of the method and keep every other: `resealed` recomputes each entry's hash and
 * proof from the one named on, so that only the check a test names fails.
 */

import { createHash, createPrivateKey, createPublicKey, sign as edSign, type KeyObject } from 'node:crypto';
import { canonicalize } from 'json-canonicalize';
import {
  createDID,
  deactivateDID,
  defaultVerifier,
  deriveNextKeyHash,
  multibaseEncode,
  prepareDataForSigning,
  updateDID,
  type DIDLog,
  type DIDLogEntry,
  type Signer,
  type WitnessProofFileEntry,
} from 'didwebvh-ts';

/** An Ed25519 key of a fixture, by its label. */
export interface WebvhKey {
  readonly label: string;
  readonly privateKey: KeyObject;
  /** The public key as a Multikey, `z6Mk...`. */
  readonly multikey: string;
  /** The key's did:key DID. */
  readonly didKey: string;
  /** The public key as an OKP JWK. */
  readonly publicJwk: { kty: 'OKP'; crv: 'Ed25519'; x: string };
  /** The 32-byte seed, as hex, so another language can sign with it too. */
  readonly seedHex: string;
}

const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/** The Ed25519 key whose seed is the SHA-256 of `label`. */
export function webvhKey(label: string): WebvhKey {
  const seed = createHash('sha256').update(`kya-os did:webvh fixture ${label}`).digest();
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: 'der', type: 'pkcs8' });
  const x = createPublicKey(privateKey).export({ format: 'jwk' }).x as string;
  const raw = Buffer.from(x, 'base64url');
  const multikey = multibaseEncode(new Uint8Array([0xed, 0x01, ...raw]), 'z' as never);
  return {
    label,
    privateKey,
    multikey,
    didKey: `did:key:${multikey}`,
    publicJwk: { kty: 'OKP', crv: 'Ed25519', x },
    seedHex: seed.toString('hex'),
  };
}

/** A `didwebvh-ts` signer over `key`, its verification method the key's did:key. */
export function webvhSigner(key: WebvhKey): Signer {
  return {
    getVerificationMethodId: () => `${key.didKey}#${key.multikey}`,
    async sign({ document, proof }) {
      const data = await prepareDataForSigning(document, proof);
      return { proofValue: multibaseEncode(new Uint8Array(edSign(null, Buffer.from(data), key.privateKey)), 'z' as never) };
    },
  };
}

/** Where a fixture DID's log is served: a host, and path segments or none. */
export interface WebvhLocation {
  readonly host: string;
  readonly paths?: readonly string[];
}

/** The DID document a fixture's entry states: `documentKey` under `#key-1`, and a card service when given. */
export function webvhDocument(did: string, documentKey: WebvhKey, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'],
    id: did,
    verificationMethod: [
      { id: `${did}#key-1`, type: 'Multikey', controller: did, publicKeyMultibase: documentKey.multikey },
    ],
    authentication: [`${did}#key-1`],
    assertionMethod: [`${did}#key-1`],
    ...extra,
  };
}

/** The did:webvh template of `location`, `{SCID}` where the SCID goes. */
export function webvhTemplate(location: WebvhLocation): string {
  return ['did:webvh:{SCID}', location.host.replaceAll(':', '%3A'), ...(location.paths ?? [])].join(':');
}

/** What {@link createWebvhLog} makes a log from. */
export interface CreateWebvhOptions {
  readonly location: WebvhLocation;
  readonly updateKey: WebvhKey;
  readonly documentKey: WebvhKey;
  readonly created: string;
  /** Members the document states beyond its key, such as `service` or `alsoKnownAs`, with `{SCID}` where the SCID goes. */
  readonly extra?: Record<string, unknown>;
  /** Keys the next entry's update keys are committed to (pre-rotation). */
  readonly nextKeys?: readonly WebvhKey[];
  /** Witnesses, each approving alone, with the threshold given. */
  readonly witnesses?: { readonly keys: readonly WebvhKey[]; readonly threshold: number };
}

/** A did:webvh DID and its log. */
export interface WebvhLog {
  readonly did: string;
  readonly log: DIDLog;
}

/** A new did:webvh DID at `options.location`, its one entry signed by `options.updateKey`. */
export async function createWebvhLog(options: CreateWebvhOptions): Promise<WebvhLog> {
  const template = webvhTemplate(options.location);
  const created = await createDID({
    address: options.location.host,
    ...(options.location.paths ? { paths: [...options.location.paths] } : {}),
    signer: webvhSigner(options.updateKey),
    updateKeys: [options.updateKey.multikey],
    didDocument: webvhDocument(template, options.documentKey, options.extra) as never,
    created: options.created,
    verifier: defaultVerifier,
    ...(options.nextKeys ? { nextKeyHashes: await Promise.all(options.nextKeys.map((key) => deriveNextKeyHash(key.multikey))) } : {}),
    ...(options.witnesses
      ? { witness: { threshold: options.witnesses.threshold, witnesses: options.witnesses.keys.map((key) => ({ id: key.didKey })) } }
      : {}),
  });
  return { did: created.did, log: created.log };
}

/** What {@link updateWebvhLog} appends. */
export interface UpdateWebvhOptions {
  readonly signer: WebvhKey;
  readonly updated: string;
  /** The document key the new entry states; by default the one before it states. */
  readonly documentKey?: WebvhKey;
  readonly extra?: Record<string, unknown>;
  /** The update keys from the new entry on; by default unchanged. */
  readonly updateKeys?: readonly WebvhKey[];
  readonly nextKeys?: readonly WebvhKey[];
  /** Witness proofs approving the entries before this one, where the log names witnesses. */
  readonly witnessProofs?: WitnessProofFileEntry[];
}

/** `fixture` with one entry more, signed by `options.signer`. */
export async function updateWebvhLog(fixture: WebvhLog, options: UpdateWebvhOptions): Promise<WebvhLog> {
  const last = fixture.log[fixture.log.length - 1]!;
  const documentKey = options.documentKey;
  const state = documentKey
    ? webvhDocument(fixture.did, documentKey, options.extra ?? withoutKeys(last.state as Record<string, unknown>))
    : undefined;
  const updated = await updateDID({
    log: fixture.log,
    signer: webvhSigner(options.signer),
    updated: options.updated,
    verifier: defaultVerifier,
    witnessProofs: options.witnessProofs ?? [],
    ...(state ? { didDocument: state as never } : {}),
    ...(options.updateKeys ? { updateKeys: options.updateKeys.map((key) => key.multikey) } : {}),
    ...(options.nextKeys ? { nextKeyHashes: await Promise.all(options.nextKeys.map((key) => deriveNextKeyHash(key.multikey))) } : {}),
  });
  return { did: fixture.did, log: updated.log };
}

/** `fixture` deactivated by `signer` at `updated`. */
export async function deactivateWebvhLog(fixture: WebvhLog, signer: WebvhKey, updated: string): Promise<WebvhLog> {
  const deactivated = await deactivateDID({ log: fixture.log, signer: webvhSigner(signer), verifier: defaultVerifier, witnessProofs: [] });
  // deactivateDID stamps the entry with the time it runs; restamp and reseal it, so the bytes are fixed.
  const log = deactivated.log.map((entry, index) => (index === deactivated.log.length - 1 ? { ...entry, versionTime: updated } : entry));
  return { did: fixture.did, log: await resealed(log, log.length - 1, [signer]) };
}

/** The members of a document other than its id and keys, so an update that changes its key keeps them. */
function withoutKeys(state: Record<string, unknown>): Record<string, unknown> {
  const { id: _id, verificationMethod: _vm, authentication: _au, assertionMethod: _am, '@context': _ctx, ...rest } = state;
  return rest;
}

/** `log` as `did.jsonl` serves it: one entry per line, each line ending in a line feed. */
export function webvhLogText(log: readonly DIDLogEntry[]): string {
  return log.map((entry) => `${JSON.stringify(entry)}\n`).join('');
}

/** The URL of the log of `did`, where the resolver reads it. */
export function webvhLogUrl(did: string): string {
  return `${webvhBaseUrl(did)}/did.jsonl`;
}

/** The URL of the witness file of `did`, beside its log. */
export function webvhWitnessUrl(did: string): string {
  return `${webvhBaseUrl(did)}/did-witness.json`;
}

/** The directory a fixture DID's files are served from: its location, or `/.well-known` for a bare host. */
function webvhBaseUrl(did: string): string {
  const [, , , host, ...paths] = did.split(':');
  const origin = `https://${decodeURIComponent(host!)}`;
  return paths.length > 0 ? `${origin}/${paths.join('/')}` : `${origin}/.well-known`;
}

/** The base58btc SHA-256 multihash of the JCS of `value`, as did:webvh hashes an entry. */
export function webvhHash(value: unknown): string {
  const digest = createHash('sha256').update(canonicalize(value)).digest();
  return multibaseEncode(new Uint8Array([0x12, 0x20, ...digest]), 'z' as never).slice(1);
}

/** `entry` without its proof. */
function unsigned(entry: DIDLogEntry): Omit<DIDLogEntry, 'proof'> {
  const { proof: _proof, ...rest } = entry;
  return rest;
}

/** `entry` signed again by `key`, made at the entry's `versionTime`, as `didwebvh-ts` makes an entry's proof. */
export async function signedAgain(entry: DIDLogEntry, key: WebvhKey): Promise<DIDLogEntry> {
  const template = {
    type: 'DataIntegrityProof' as const,
    cryptosuite: 'eddsa-jcs-2022' as const,
    verificationMethod: `${key.didKey}#${key.multikey}`,
    created: entry.versionTime,
    proofPurpose: 'assertionMethod' as const,
  };
  const { proofValue } = await webvhSigner(key).sign({ document: unsigned(entry) as never, proof: template });
  return { ...unsigned(entry), proof: [{ ...template, proofValue }] } as DIDLogEntry;
}

/**
 * `log` with each entry from `from` on given the hash and the proof it would have, as made: its
 * `versionId` recomputed from the entry before it, and signed by `signers[i - from]`, or the last
 * signer given. The entries before `from`, the genesis entry's SCID included, are left as they are.
 */
export async function resealed(log: readonly DIDLogEntry[], from: number, signers: readonly WebvhKey[]): Promise<DIDLogEntry[]> {
  const out = log.slice(0, from).map((entry) => structuredClone(entry));
  for (let index = from; index < log.length; index++) {
    const entry = structuredClone(unsigned(log[index]!)) as DIDLogEntry;
    const previous = index === 0 ? entry.parameters.scid! : out[index - 1]!.versionId;
    entry.versionId = `${index + 1}-${webvhHash({ ...entry, versionId: previous })}`;
    out.push(await signedAgain(entry, signers[Math.min(index - from, signers.length - 1)]!));
  }
  return out;
}

/**
 * The witness file approving each entry of `log`, by each of `witnesses`: a proof over the entry's
 * `{ versionId }`, made at the entry's `versionTime`, as `signWitnessProofEntry` makes one at the
 * time it runs.
 */
export async function webvhWitnessFile(log: readonly DIDLogEntry[], witnesses: readonly WebvhKey[]): Promise<WitnessProofFileEntry[]> {
  return Promise.all(
    log.map(async (entry) => ({
      versionId: entry.versionId,
      proof: await Promise.all(
        witnesses.map(async (witness) => {
          const template = {
            type: 'DataIntegrityProof' as const,
            cryptosuite: 'eddsa-jcs-2022' as const,
            verificationMethod: `${witness.didKey}#${witness.multikey}`,
            created: entry.versionTime,
            proofPurpose: 'assertionMethod' as const,
          };
          const { proofValue } = await webvhSigner(witness).sign({ document: { versionId: entry.versionId } as never, proof: template });
          return { ...template, proofValue };
        }),
      ),
    })),
  );
}
