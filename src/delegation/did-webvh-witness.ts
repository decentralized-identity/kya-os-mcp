/**
 * The witness file of a did:webvh log, `did-witness.json`, as `didwebvh-ts` is given it
 * (SPEC-ENTITY-CARD.md §5.5, SPEC.md §4.4.2): of each witness the log names, one proof, the first
 * that verifies, the latest version of the log first. The method checks every witness proof it is
 * handed, for every entry the proof can approve, so a file served with many proofs, or with proofs
 * of witnesses the log never names, would decide how much a verifier checks; handed one proof of
 * each witness, it checks no more than the log's own witnesses ask, and the file is refused before
 * any of them is checked when even those would ask more than the resolution allows.
 */

import { isRecord } from '../utils/guards.js';
import { linesOf, versionIdsOf, type Ed25519Verify, type WebvhMethod } from './did-webvh-method.js';

/** The DID part of a DID URL, or of a DID: what comes before its `#`. */
function didPart(id: string): string {
  const fragment = id.indexOf('#');
  return fragment === -1 ? id : id.slice(0, fragment);
}

/** The DIDs `logText` names as witnesses in any entry's `witness` parameter. */
function witnessesNamedIn(logText: string): Set<string> {
  const named = new Set<string>();
  for (const line of linesOf(logText)) {
    const parameters = (JSON.parse(line) as { parameters?: { witness?: { witnesses?: unknown } } }).parameters;
    const witnesses = parameters?.witness?.witnesses;
    if (!Array.isArray(witnesses)) continue;
    for (const witness of witnesses) if (isRecord(witness) && typeof witness['id'] === 'string') named.add(didPart(witness['id']));
  }
  return named;
}

/** A witness proof in the form `didwebvh-ts` takes one, with the witness it is by and that witness's key. */
interface WitnessProof {
  /** The number of the entry it approves, and that entry's `versionId`. */
  readonly number: number;
  readonly versionId: string;
  readonly proof: Readonly<Record<string, unknown>>;
  /** The `did:key` DID of the witness whose key it names. */
  readonly witness: string;
  /** The 32 bytes of that Ed25519 key. */
  readonly publicKey: Uint8Array;
}

/** A did:key verification method as `didwebvh-ts` reads a witness proof's: the DID, then its key again as the fragment, if any. */
const DID_KEY_METHOD = /^did:key:([^#/?]+)(?:#([^#/?]+))?$/;

/**
 * `proof`, of the entry `versionId`, number `number`, as a {@link WitnessProof}, when it is in the
 * form `didwebvh-ts` checks before it verifies one: a `DataIntegrityProof` of `eddsa-jcs-2022` for
 * `assertionMethod`, with a `proofValue`, whose verification method is an Ed25519 did:key. `undefined`
 * otherwise, as the method would reject it unverified.
 */
function witnessProofOf(proof: unknown, versionId: string, number: number, method: WebvhMethod): WitnessProof | undefined {
  if (!isRecord(proof) || proof['type'] !== 'DataIntegrityProof' || proof['proofPurpose'] !== 'assertionMethod') return undefined;
  if (proof['cryptosuite'] !== 'eddsa-jcs-2022' || typeof proof['proofValue'] !== 'string') return undefined;
  const parsed = typeof proof['verificationMethod'] === 'string' ? DID_KEY_METHOD.exec(proof['verificationMethod']) : null;
  if (parsed === null || (parsed[2] !== undefined && parsed[2] !== parsed[1])) return undefined;
  let key: Uint8Array;
  try {
    key = method.multibaseDecode(parsed[1]!).bytes;
  } catch {
    return undefined;
  }
  if (key.length !== 34 || key[0] !== 0xed || key[1] !== 0x01) return undefined;
  return { number, versionId, proof, witness: `did:key:${parsed[1]!}`, publicKey: key.slice(2) };
}

/** Whether `candidate` verifies over its entry's `{ versionId }`, as `didwebvh-ts` verifies a witness proof, through `verify`. */
async function witnessProofVerifies(candidate: WitnessProof, method: WebvhMethod, verify: Ed25519Verify): Promise<boolean> {
  const { proofValue, ...unsigned } = candidate.proof;
  let input: Uint8Array;
  let signature: Uint8Array;
  try {
    input = await method.prepareDataForSigning({ versionId: candidate.versionId }, unsigned as never);
    signature = method.multibaseDecode(proofValue as string).bytes;
  } catch {
    return false;
  }
  return verify(signature, input, candidate.publicKey);
}

/**
 * The witness file `text` as `didwebvh-ts` is given it, for the log `logText`: of each witness the
 * log names, the first of its proofs that verifies, its proofs at the latest version of the log
 * first and in the file's order within a version, since an approval of a version approves every
 * version before it. A proof of a version the log does not hold, of a DID the log names no witness,
 * or not in the form the method checks, is dropped unverified; every proof verified goes through
 * `verify`, which counts it against the resolution's signature budget. Its text, or why the file is
 * refused: it is not a list, or the proofs kept, each counted once for each entry it can approve,
 * would ask more than `maxChecks` witness proof checks of the method.
 */
export async function keptWitnessFile(
  text: string,
  logText: string,
  method: WebvhMethod,
  verify: Ed25519Verify,
  maxChecks: number,
): Promise<{ readonly text: string } | { readonly refusal: string }> {
  const file: unknown = JSON.parse(text);
  if (!Array.isArray(file)) return { refusal: 'its witness file is not a list of approvals' };
  const numberOf = new Map(versionIdsOf(logText).map((versionId, index) => [versionId, index + 1]));
  const named = witnessesNamedIn(logText);
  const candidates = new Map<string, WitnessProof[]>();
  for (const approval of file) {
    if (!isRecord(approval) || typeof approval['versionId'] !== 'string' || !Array.isArray(approval['proof'])) continue;
    const versionId = approval['versionId'];
    const number = numberOf.get(versionId);
    if (number === undefined) continue;
    for (const proof of approval['proof'] as unknown[]) {
      const candidate = witnessProofOf(proof, versionId, number, method);
      if (candidate === undefined || !named.has(candidate.witness)) continue;
      const proofs = candidates.get(candidate.witness) ?? [];
      proofs.push(candidate);
      candidates.set(candidate.witness, proofs);
    }
  }
  const kept: WitnessProof[] = [];
  for (const proofs of candidates.values()) {
    // A stable sort: the latest version first, the file's order within a version.
    for (const candidate of proofs.sort((a, b) => b.number - a.number)) {
      if (await witnessProofVerifies(candidate, method, verify)) {
        kept.push(candidate);
        break;
      }
    }
  }
  let checks = 0;
  for (const { number } of kept) checks += number;
  if (checks > maxChecks) {
    return { refusal: `its witness file asks more witness proof checks than the ${maxChecks.toLocaleString('en-US')} a resolution makes` };
  }
  const byVersion = new Map<string, unknown[]>();
  for (const { versionId, proof } of kept.sort((a, b) => a.number - b.number)) {
    const proofs = byVersion.get(versionId) ?? [];
    proofs.push(proof);
    byVersion.set(versionId, proofs);
  }
  return { text: JSON.stringify([...byVersion].map(([versionId, proof]) => ({ versionId, proof }))) };
}
