/**
 * What the call record vectors (REFERENCE-IMPLEMENTATION.md, "A call record a server signs") are
 * minted with: FIXED test-only parties and a fixed time. Ed25519 signs deterministically, so the
 * generator (./generate.ts) writes the same file on every run. Never use these keys for anything real.
 */

import { createPrivateKey, sign } from 'node:crypto';
import { callRecordArgs, callRecordKey } from '../../src/delegation/call-record-key.js';
import { publicKeyToJwk, extractPublicKeyFromDidKey } from '../../src/delegation/did-key-resolver.js';
import { base64urlEncodeFromBytes, base64urlEncodeFromString } from '../../src/utils/base64.js';
import { ED25519_KEY_SIZE, ED25519_PKCS8_DER_HEADER } from '../../src/utils/ed25519-constants.js';
import { fixedParty } from '../crypto-kit.js';

/** The time every record is made at, in epoch seconds: the suite's fixed time. */
export const NOW = 1_750_000_000;
/** The server that signs, and the key its DID document lists under `assertionMethod`. */
export const SERVER_DID = 'did:web:server.example.com';
export const SERVER_KID = `${SERVER_DID}#key-1`;
/** Another DID the same server has: a record is never signed as it. */
export const SERVER_OTHER_DID = 'did:web:records.server.example.com';
export const WALLET_DID = 'did:web:wallet.example';
export const GRANT = 'urn:uuid:3f2b8c64-5d1e-4a7b-9c0d-1e2f3a4b5c6d';
/** The call's id: 18 bytes in base64url. */
export const CALL_ID = 'AAECAwQFBgcICQoLDA0ODxAR';

const server = fixedParty('org.kya-os/conformance/call-record/server');
/** Another party, whose key the server's document does not list. */
export const OTHER = fixedParty('org.kya-os/conformance/call-record/other');
export const AGENT = fixedParty('org.kya-os/conformance/call-record/agent');
/** The secret the record keys derive from: 32 bytes, test-only. */
export const SECRET = Uint8Array.from({ length: 32 }, (_, index) => index);
/** The arguments of the call every record is of. */
export const ARGUMENTS = { note: 'buy milk', done: false };

/** The server's public key as its DID document publishes it. */
export const SERVER_JWK = { ...publicKeyToJwk(Uint8Array.from(Buffer.from(server.publicKey, 'base64'))), kid: SERVER_KID };
export const AGENT_JWK = publicKeyToJwk(extractPublicKeyFromDidKey(AGENT.did)!);

/** The private key of a party, from the 32-byte seed of its fixed key. */
const privateKeyOf = (party: { privateKey: string }) =>
  createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_DER_HEADER, Buffer.from(party.privateKey, 'base64').subarray(0, ED25519_KEY_SIZE)]),
    format: 'der',
    type: 'pkcs8',
  });

/** `text` as a compact JWS's segment. */
const segment = (text: string): string => base64urlEncodeFromString(text);

/** A compact JWS of `headerText` and `payloadText`, as written, with `signature` if given, else signed by `by`, the server's key unless another is. */
export function compact(headerText: string, payloadText: string, signature?: Uint8Array, by: { privateKey: string } = server): string {
  const signing = `${segment(headerText)}.${segment(payloadText)}`;
  const bytes = signature ?? sign(null, Buffer.from(signing), privateKeyOf(by));
  return `${signing}.${base64urlEncodeFromBytes(new Uint8Array(bytes))}`;
}

/** The header a record has. */
export const HEADER = { alg: 'EdDSA', typ: 'kya-call-record+jwt', kid: SERVER_KID };

/** The payload of an allowed call, whose `args` is the tag of {@link ARGUMENTS} under its own key. */
export async function allowedPayload(): Promise<Record<string, unknown>> {
  const members = { iss: SERVER_DID, grant: GRANT, jti: CALL_ID };
  return {
    iss: SERVER_DID,
    aud: WALLET_DID,
    jti: CALL_ID,
    iat: NOW,
    grant: GRANT,
    agent: AGENT.did,
    event: 'call',
    scopes: ['notes:write'],
    outcome: 'allowed',
    args: await callRecordArgs(await callRecordKey(SECRET, members), ARGUMENTS),
  };
}

/** The record of `payload` under `header`, both as JSON. */
export const recordOf = (payload: Record<string, unknown>, header: Record<string, unknown> = HEADER, by?: { privateKey: string }): string =>
  compact(JSON.stringify(header), JSON.stringify(payload), undefined, by);

/** `payload` with each member of `changes` set, and a member whose change is `undefined` removed. */
export function changed(payload: Record<string, unknown>, changes: Record<string, unknown>): Record<string, unknown> {
  const next = { ...payload, ...changes };
  for (const [member, value] of Object.entries(changes)) if (value === undefined) delete next[member];
  return next;
}
