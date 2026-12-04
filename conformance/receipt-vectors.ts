#!/usr/bin/env node
/**
 * Deterministic generator for the vectors of a response proof that names the request proof it
 * answers (SPEC.md §7.8, suite 1.15.0), `conformance/vectors/signed-proof-receipt.json`.
 *
 * `requestHash` covers the tool and its business arguments, so two calls of one tool with the same
 * arguments have one hash. A server's receipt names the request proof its call carried, by
 * `requestProofDigest`, and a caller holds the receipt to the request proof it sent
 * (`expected.requestProof`). Each vector turns on one rule of how a verifier does so. The parties'
 * keys and the clock are fixed, and Ed25519 signs deterministically, so re-running reproduces
 * byte-identical files.
 *
 *   run:  tsx conformance/receipt-vectors.ts   (npm run conformance:generate:receipt)
 */

import { pathToFileURL } from 'node:url';
import {
  ProofGenerator,
  delegationRefOf,
  digestDelegationChain,
  generateRequestProof,
  requestProofDigest,
  type DetachedProof,
  type ProofOptions,
  type ReceivedCredential,
  type ToolResponse,
} from '../src/index.js';
import {
  KYA_OS_CARD_PROOF_META_KEY,
  buildCardProof,
  createCardReceipts,
  ed25519SignerFromJwk,
  requireProof,
  type CardProofMeta,
  type CardProofPass,
} from '../src/card/index.js';
import { extractPublicKeyFromDidKey, publicKeyToJwk } from '../src/delegation/did-key-resolver.js';
import { jwsProtectedHeader } from '../src/utils/crypto-service.js';
import { ENTITY_DID, ENTITY_KEY, KID as ENTITY_KID, T0_MS } from './card-fixtures.js';
import { fixedParty, signProofMeta, type KeyedParty } from './crypto-kit.js';
import { NOW, SERVER_DID, credential, crypto } from './request-binding-kit.js';
import type { ConformanceVector, SignedProofInput, VectorFile } from './types.js';
import { SUITE_VERSION, writeVectorFile } from './vector-files.js';

const hash = (bytes: Uint8Array): Promise<string> => crypto.hash(bytes);

/** The server that signs every receipt, the holder that makes every session request proof, and the user that delegates to it. */
export const SERVER = fixedParty('org.kya-os/conformance/receipt/server');
export const HOLDER = fixedParty('org.kya-os/conformance/receipt/holder');
export const USER = fixedParty('org.kya-os/conformance/receipt/user');

/** The call every proof is of, as the server receives it, and what it returned when it allowed the call. */
const TOOL = 'records.read';
const ARGUMENTS = { recordId: 'r-1' };
const REQUEST = { method: 'tools/call', params: { name: TOOL, arguments: ARGUMENTS } };
const RESPONSE: ToolResponse = { data: [{ type: 'text', text: 'released r-1' }] };
/** The session of the session-form receipts. */
const SESSION = { sessionId: 'sess_receipt', audience: SERVER_DID };

const serverGenerator = new ProofGenerator(SERVER, crypto);
const serverJwk = { ...publicKeyToJwk(extractPublicKeyFromDidKey(SERVER.did)!), kid: SERVER.kid };

/** `meta` signed again by `party` at the suite's fixed time, under `nonce` and `header`. */
const signedAtNow = (
  party: KeyedParty,
  meta: DetachedProof['meta'],
  nonce: string,
  header?: Record<string, unknown>,
): Promise<DetachedProof> => signProofMeta(party, { ...meta, ts: NOW, nonce }, header);

/**
 * The holder's request proof for the call, made by the package's own generator, `delegation` among
 * the arguments when one is given, and signed again at the suite's fixed time under the header the
 * generator wrote.
 */
async function requestProof(nonce: string, delegation?: ReceivedCredential): Promise<DetachedProof> {
  const draft = await generateRequestProof({
    identity: HOLDER,
    crypto,
    toolName: TOOL,
    args: delegation === undefined ? ARGUMENTS : { ...ARGUMENTS, _kyaos_delegation: delegation },
    audience: SERVER_DID,
    sessionId: SESSION.sessionId,
  });
  return signedAtNow(HOLDER, draft.meta, nonce, jwsProtectedHeader(draft.jws));
}

/** The server's session-form receipt for the call, with `options`, signed at the suite's fixed time. */
async function receipt(nonce: string, response: ToolResponse | undefined, options: ProofOptions): Promise<DetachedProof> {
  const draft = await serverGenerator.generateProof(REQUEST, response, SESSION, options);
  return signedAtNow(SERVER, draft.meta, nonce);
}

/** An Entity Card request proof for `call`, signed with the card fixtures' key at their fixed clock. */
async function cardProof(call: { method: string; params: Record<string, unknown> }, nonce: string): Promise<CardProofMeta> {
  const signer = await ed25519SignerFromJwk({ did: ENTITY_DID, kid: ENTITY_KID, privateJwk: ENTITY_KEY });
  return (await buildCardProof(call, signer, { audience: SERVER.did, nonce, now: () => T0_MS }))[KYA_OS_CARD_PROOF_META_KEY];
}

/**
 * The pass the Entity Card guard gives `request`, whose request proof it reads from `params._meta`:
 * the card fixtures' key, the server as the audience, and the fixtures' clock. A Card receipt for
 * an allowed call names the request proof of this pass, and no other.
 */
async function guarded(request: { method: string; params: Record<string, unknown> }): Promise<CardProofPass> {
  const guard = requireProof({
    resolveKey: () => ({ kty: 'OKP', crv: 'Ed25519', x: ENTITY_KEY.x, kid: ENTITY_KID }),
    trustResolveKeyAuthority: true,
    expectedAudience: SERVER.did,
    consumeNonceIfFresh: () => true,
    now: () => T0_MS,
  });
  const verdict = await guard(request, request.params._meta);
  if (!verdict.ok) throw new Error(`expected the card guard to pass the call: ${verdict.error.reasons.join(', ')}`);
  return verdict;
}

/** `proof` with the signature of its JWS written as `rewrite` writes it. */
function withSignature<P extends { jws: string }>(proof: P, rewrite: (signature: string) => string): P {
  const [header, payload, signature] = proof.jws.split('.') as [string, string, string];
  return { ...proof, jws: `${header}.${payload}.${rewrite(signature)}` };
}

/** A signature of 86 characters with the four spare bits of its last character set: the same bytes. */
function spareBitsSet(signature: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  if (signature.length !== 86) throw new Error('expected the 86 characters of an Ed25519 signature');
  const written = alphabet[alphabet.indexOf(signature.at(-1)!) | 0b1111]!;
  if (written === signature.at(-1)) throw new Error('expected a signature whose spare bits are clear');
  return `${signature.slice(0, -1)}${written}`;
}

export async function receiptVectorFile(): Promise<VectorFile> {
  // Two request proofs for one call, and the receipt for each.
  const [first, second] = [await requestProof('nonce-receipt-0001'), await requestProof('nonce-receipt-0002')];
  const named = async (proof: DetachedProof) => ({ requestProofDigest: await requestProofDigest(proof, hash) });
  const firstReceipt = await receipt('nonce-receipt-server-0001', RESPONSE, await named(first));
  const secondReceipt = await receipt('nonce-receipt-server-0002', RESPONSE, await named(second));
  // A receipt from a server that names no request proof: its session alone, as a 1.x server's.
  const sessionOnly = await receipt('nonce-receipt-server-0003', RESPONSE, {});
  const swapped = { ...firstReceipt, meta: { ...firstReceipt.meta, requestProofDigest: secondReceipt.meta.requestProofDigest! } };

  // A call under a delegation, allowed, and another refused, each with a request proof that states it.
  const read = await credential({ issuer: USER, subjectDid: HOLDER.did, id: 'del-receipt-read', scopes: ['records:read'] });
  const chain = [read];
  const delegationClaims = {
    delegationRef: (await delegationRefOf(read, hash))!,
    delegationChainDigest: (await digestDelegationChain(chain, hash)).chain,
  };
  const delegated = await requestProof('nonce-receipt-0003', read);
  const delegatedReceipt = await receipt('nonce-receipt-server-0004', RESPONSE, { ...(await named(delegated)), ...delegationClaims });
  const refusedProof = await requestProof('nonce-receipt-0004', read);
  const refusal = await receipt('nonce-receipt-server-0005', undefined, {
    ...(await named(refusedProof)),
    ...delegationClaims,
    outcome: 'denied',
    reason: 'insufficient_scope',
  });

  // An Entity Card call: no session, and a receipt that names its request proof alone.
  const cardFirst = await cardProof(REQUEST, 'n-receipt-card-0001');
  const cardSecond = await cardProof(REQUEST, 'n-receipt-card-0002');
  const cardCall = (proof: CardProofMeta) => ({
    method: REQUEST.method,
    params: { ...REQUEST.params, _meta: { [KYA_OS_CARD_PROOF_META_KEY]: proof } },
  });
  const cardDraft = await createCardReceipts({ identity: SERVER, crypto, bindResponseProofs: true })
    .sign({ request: cardCall(cardFirst), verified: await guarded(cardCall(cardFirst)), response: RESPONSE });
  const cardReceipt = await signedAtNow(SERVER, cardDraft.meta, 'nonce-receipt-server-0006');
  const { requestProofDigest: _named, ...namingNeither } = cardReceipt.meta;
  const cardNamingNeither = await signedAtNow(SERVER, namingNeither as DetachedProof['meta'], 'nonce-receipt-server-0006');
  const [cardHeader, , cardSignature] = cardFirst.jws.split('.') as [string, string, string];
  const cardAttached = { ...cardFirst, jws: `${cardHeader}.${Buffer.from('{}').toString('base64url')}.${cardSignature}` };

  const inputOf = (proof: DetachedProof, expected: NonNullable<SignedProofInput['expected']>): SignedProofInput => ({
    proof,
    publicKeyJwk: serverJwk,
    now: NOW,
    skewSeconds: 300,
    expected,
  });
  const allowedCall = (proof: DetachedProof, held: unknown) => inputOf(proof, { request: REQUEST, response: RESPONSE, requestProof: held });
  const vector = (
    name: string,
    expected: 'pass' | 'fail',
    description: string,
    reason: string,
    input: SignedProofInput,
  ): ConformanceVector => ({ id: `signed-proof/receipt-${name}`, category: 'signed-proof', description, expected, reason, input });

  const [header, , signature] = first.jws.split('.') as [string, string, string];
  const vectors: ConformanceVector[] = [
    // (a) Two calls of one tool with the same arguments.
    vector('own', 'pass',
      "A receipt that names the request proof its call carried, held to that request proof",
      'The receipt signs the digest of the request proof the caller sent, so it is the receipt for that call',
      allowedCall(firstReceipt, first)),
    vector('identical-call', 'fail',
      'That receipt, held to the request proof of a second call of the same tool with the same arguments',
      'The two calls have one requestHash and two request proofs, so the receipt for one is no receipt for the other',
      allowedCall(firstReceipt, second)),
    vector('identical-call-own', 'pass',
      "The second call's receipt, held to the second call's request proof",
      'Each call has its own receipt',
      allowedCall(secondReceipt, second)),
    vector('identical-call-crossed', 'fail',
      "The second call's receipt, held to the first call's request proof",
      'Neither receipt verifies as the other call\'s, whichever way they are crossed',
      allowedCall(secondReceipt, first)),
    vector('unbound', 'fail',
      'A receipt that names its session and no request proof, held to the request proof its call carried',
      'A caller that holds the request proof it sent rejects a receipt that names none: it does not say which call it answers',
      allowedCall(sessionOnly, first)),
    vector('not-held', 'pass',
      'A receipt that names its request proof, verified by a caller that holds none',
      'The claim is covered by the signature and compared with nothing when no request proof is held',
      inputOf(firstReceipt, { request: REQUEST, response: RESPONSE })),
    vector('digest-swapped', 'fail',
      "The first call's receipt with its requestProofDigest replaced, after signing, by the second call's, held to the second call's request proof",
      'The claim is covered by the signature, so a receipt cannot be made to name another call without the server\'s key',
      allowedCall(swapped, second)),
    // (b) A call under a delegation.
    vector('delegation-chain', 'pass',
      'A receipt that names the request proof of a delegated call and the chain that authorized it, held to both',
      'A receipt names the call and the chain together: the request proof, delegationRef and delegationChainDigest',
      inputOf(delegatedReceipt, { request: REQUEST, response: RESPONSE, requestProof: delegated, delegationChain: chain })),
    vector('delegation-chain-other-call', 'fail',
      'That receipt, held to the chain it binds and the request proof of another call of the same tool with the same arguments',
      'The request proof is compared before the chain: a receipt for another call is that, whatever chain it binds',
      inputOf(delegatedReceipt, { request: REQUEST, response: RESPONSE, requestProof: first, delegationChain: chain })),
    // (c) A refusal.
    vector('refused', 'pass',
      'A refusal that names the request proof its call carried and the chain it was shown, held as a refusal to both',
      'A refusal names what the call carried and presented as evidence, and verifies against them',
      inputOf(refusal, { request: REQUEST, requestProof: refusedProof, delegationChain: chain, outcome: 'denied' })),
    vector('refused-other-call', 'fail',
      'That refusal, held as a refusal to the chain and the request proof of the allowed call',
      'A refusal names the request proof of the call it refused, and of no other',
      inputOf(refusal, { request: REQUEST, requestProof: delegated, delegationChain: chain, outcome: 'denied' })),
    // (d) The Entity Card form, which has no session.
    vector('card', 'pass',
      'An Entity Card server\'s receipt, with no sessionId, that names the org.kya-os/proof.v1 its call carried, held to the call as sent and that proof',
      'A receipt that names the request proof it answers needs no session',
      inputOf(cardReceipt, { request: cardCall(cardFirst), response: RESPONSE, requestProof: cardFirst })),
    vector('card-identical-call', 'fail',
      'That receipt, held to the Card request proof of a second call of the same tool with the same arguments',
      'The second request proof has another nonce and another signature, so another digest',
      inputOf(cardReceipt, { request: cardCall(cardSecond), response: RESPONSE, requestProof: cardSecond })),
    vector('card-names-neither', 'fail',
      'An Entity Card receipt signed with neither a sessionId nor a requestProofDigest',
      'A proof names its session, the request proof it answers, or both; one that names neither is not of its form',
      inputOf(cardNamingNeither, { request: cardCall(cardFirst), response: RESPONSE })),
    // (e) The ways a request proof's signature is written.
    vector('detached', 'pass',
      'The first receipt, held to its request proof sent detached, with an empty payload segment',
      'The payload of the signed form is the one rebuilt from the claims, so the attached and detached forms have one digest',
      allowedCall(firstReceipt, { ...first, jws: `${header}..${signature}` })),
    vector('spare-bits', 'pass',
      'The first receipt, held to its request proof with the four spare bits of the signature\'s last character set',
      'The signature is read to its bytes, and the spare bits are dropped, so both strings give one digest',
      allowedCall(firstReceipt, withSignature(first, spareBitsSet))),
    vector('card-spare-bits', 'pass',
      'The Card receipt, held to its request proof with the four spare bits of the signature\'s last character set',
      'The same reading applies to an Entity Card request proof',
      inputOf(cardReceipt, { request: cardCall(cardFirst), response: RESPONSE, requestProof: withSignature(cardFirst, spareBitsSet) })),
    vector('padded', 'fail',
      'The first receipt, held to its request proof with == after the signature',
      'A padded segment is not read (SPEC.md §7.4), so the request proof has no signed form and no receipt names it',
      allowedCall(firstReceipt, withSignature(first, (written) => `${written}==`))),
    vector('white-space', 'fail',
      'The first receipt, held to its request proof with a space inside the signature',
      'A segment with white space is not read (SPEC.md §7.4), so the request proof has no signed form and no receipt names it',
      allowedCall(firstReceipt, withSignature(first, (written) => `${written.slice(0, 40)} ${written.slice(40)}`))),
    vector('card-attached', 'fail',
      'The Card receipt, held to its request proof with a payload segment put in its detached JWS',
      'An Entity Card request proof\'s JWS is detached, and one that carries a payload segment has no signed form',
      inputOf(cardReceipt, { request: cardCall(cardFirst), response: RESPONSE, requestProof: cardAttached })),
  ];
  return { version: SUITE_VERSION, category: 'signed-proof', vectors };
}

export async function generateReceiptVectors(): Promise<void> {
  writeVectorFile(await receiptVectorFile(), 'signed-proof-receipt.json');
  console.log('Receipt conformance vectors generated (deterministic).');
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  generateReceiptVectors().catch((error) => {
    console.error(error);
    process.exit(1);
  });
}
