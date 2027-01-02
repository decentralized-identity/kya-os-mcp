/**
 * Test helper: entry notes, and the wallets, persons and grants they speak of, for the cases of
 * `delegation.trustedRootWallets`. A note is made by the steps a wallet makes one by, in the format
 * `src/delegation/entry-note.ts` reads:
 * - its header `{ alg: "EdDSA", typ: "kya-entry-note+jwt", kid: <wallet>#entry-note }`;
 * - its payload read from the grant exactly as it travels: `iss` the wallet, `sub` the grant's `jti`,
 *   `iat` in whole seconds, `grantIssuer` the grant's `iss`, `grantSha256` the SHA-256 of the grant's
 *   JWT in base64url, and `credentialStatus` the grant's entry, copied member by member in the
 *   format's order;
 * - each of the two as its JSON text in base64url, and the Ed25519 signature of `header.payload` by
 *   the wallet's `#entry-note` key.
 * A grant is made to an agent, whose proof of a call is made as an agent makes one (`proofBy`).
 * A case may change the header or the payload before the wallet signs, so the note it gets is signed
 * and wrong in that one member alone, or have another key sign it. Every key is made at run time.
 */
import { createHash, randomUUID } from 'node:crypto';
import { delegationRecord, keyOf, signedJwt } from '../../../__tests__/utils/delegation-credentials.js';
import { methodOf } from '../../../__tests__/utils/did-documents.js';
import { NodeCryptoProvider } from '../../../__tests__/utils/node-crypto-provider.js';
import { generateRequestProof } from '../../../delegation/holder-binding.js';
import type { DIDDocument } from '../../../delegation/vc-verifier.types.js';
import type { AgentIdentity } from '../../../providers/base.js';
import type { CredentialStatus, DetachedProof } from '../../../types/protocol.js';
import { didKeyFragment, generateDidKeyFromBase64 } from '../../../utils/did-helpers.js';

const crypto = new NodeCryptoProvider();
const encoder = new TextEncoder();
/** A JOSE segment: the JSON text of `value` in base64url. */
const segment = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');

/** The note's type, as its header names it. */
export const ENTRY_NOTE_TYPE = 'kya-entry-note+jwt';

/** A wallet: its DID, and its `#entry-note` key, which its DID document lists under `assertionMethod` as a Multikey. */
export interface Wallet {
  readonly did: string;
  readonly key: AgentIdentity;
  readonly document: DIDDocument;
}

/** A wallet at `did`, with a fresh `#entry-note` key. */
export async function walletAt(did: string): Promise<Wallet> {
  const key = await keyOf(did, 'entry-note');
  const method = { ...methodOf(key, { form: 'multibase' }), type: 'Multikey' };
  return { did, key, document: { id: did, verificationMethod: [method], assertionMethod: [method.id] } as DIDDocument };
}

/** The `#list-signer` service by which a person's DID document names the wallet that signs the person's lists. */
export const listSignerService = (wallet: string, id = '#list-signer') => ({ id, type: 'KyaOsStatusListSigner', serviceEndpoint: wallet });

/** A person: their DID, the `#key-1` key that signs their grants, and their DID document with the services given. */
export interface Person {
  readonly did: string;
  readonly key: AgentIdentity;
  document(services: readonly unknown[]): DIDDocument;
}

/** A person at `did`, with a fresh `#key-1` key listed under `assertionMethod`. */
export async function personAt(did: string): Promise<Person> {
  const key = await keyOf(did, 'key-1');
  return {
    did,
    key,
    document: (services) => ({ id: did, verificationMethod: [methodOf(key)], assertionMethod: [key.kid], service: [...services] }) as DIDDocument,
  };
}

/** An agent: the did:key its key is, and that key, which a grant made to it is used with. */
export interface Agent {
  readonly did: string;
  readonly key: AgentIdentity;
}

/** A fresh agent. */
export async function anAgent(): Promise<Agent> {
  const keys = await crypto.generateKeyPair();
  const did = generateDidKeyFromBase64(keys.publicKey);
  return { did, key: { did, kid: `${did}#${didKeyFragment(did)}`, ...keys, type: 'development', createdAt: new Date().toISOString() } };
}

/** The call a holder proof is made for: the tool, its arguments, the server, and the grant it names (`none` for no grant). */
export interface ProvedCall {
  readonly toolName?: string;
  readonly args?: Record<string, unknown>;
  readonly audience: string;
  readonly grant: string;
}

/** The proof `agent` makes for a call, by default one of `orders.place` with no arguments. Each is good once. */
export function proofBy(agent: Agent, { toolName = 'orders.place', args = {}, audience, grant }: ProvedCall): Promise<DetachedProof> {
  return generateRequestProof({ identity: agent.key, crypto, toolName, args, audience, delegation: grant });
}

/** The status entry of a grant, on a list at `list`, at index 7, as a wallet writes one. */
export function entryOn(list: string): CredentialStatus {
  return { id: `${list}#7`, type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '7', statusListCredential: list };
}

/** A grant as it travels, a VC-JWT, and its payload as the maker reads it. */
export interface Grant {
  readonly jwt: string;
  readonly payload: { readonly jti: string; readonly iss: string; readonly vc: { readonly credentialStatus: CredentialStatus } };
}

/**
 * A grant's payload as a case changes it before the person signs: the JWT's own claims, and what the
 * credential states of its id, its agent, its audience, when it was made, its end and its scopes.
 */
export interface GrantPayload {
  aud?: unknown;
  exp?: unknown;
  jti?: unknown;
  sub?: unknown;
  readonly vc: {
    id?: unknown;
    issuanceDate?: unknown;
    expirationDate?: unknown;
    readonly credentialSubject: {
      id?: unknown;
      readonly delegation: { subjectDid?: unknown; metadata?: Record<string, unknown>; readonly constraints: { audience?: unknown; notAfter?: unknown; scopes?: unknown } };
    };
  };
}

/**
 * A grant `person` signs to `agentDid` for `orders:place` on the server `audience`, for an hour, as a
 * VC-JWT whose status entry is `credentialStatus`. It states its audience as `constraints.audience`,
 * and its end three times, as a wallet writes one: the JWT's `exp`, the credential's `expirationDate`
 * and `constraints.notAfter`. A case may have `change` take any of them out, or state another, before
 * the person signs.
 */
export async function grantBy(
  person: Person,
  agentDid: string,
  credentialStatus: CredentialStatus,
  audience: string,
  change: (payload: GrantPayload) => void = () => undefined,
): Promise<Grant> {
  const constraints = { scopes: ['orders:place'], notAfter: Math.floor(Date.now() / 1000) + 3600, audience };
  const record = delegationRecord(person.did, { vcId: `urn:uuid:${randomUUID()}`, subjectDid: agentDid, constraints });
  const edit = (json: string): string => {
    const payload = JSON.parse(json) as GrantPayload;
    change(payload);
    return JSON.stringify(payload);
  };
  const jwt = await signedJwt(person.key, { record, credentialStatus, kid: person.key.kid, edit });
  return { jwt, payload: JSON.parse(Buffer.from(jwt.split('.')[1]!, 'base64url').toString('utf8')) as Grant['payload'] };
}

/** What a case changes in a note: its header or its payload before it is signed, or the key that signs it. */
export interface NoteChanges {
  readonly header?: (header: Record<string, unknown>) => Record<string, unknown>;
  readonly payload?: (payload: Record<string, unknown>) => Record<string, unknown>;
  readonly signer?: AgentIdentity;
}

/** The entry note `wallet` gives for `grant`, by the maker's steps, with `changes` made. */
export async function entryNoteOf(wallet: Pick<Wallet, 'did' | 'key'>, grant: Grant, changes: NoteChanges = {}): Promise<string> {
  const entry = grant.payload.vc.credentialStatus;
  const payload = {
    iss: wallet.did,
    sub: grant.payload.jti,
    iat: Math.floor(Date.now() / 1000),
    grantIssuer: grant.payload.iss,
    grantSha256: createHash('sha256').update(grant.jwt).digest('base64url'),
    credentialStatus: {
      id: entry.id,
      type: entry.type,
      statusPurpose: entry.statusPurpose,
      statusListIndex: entry.statusListIndex,
      statusListCredential: entry.statusListCredential,
    },
  };
  const header = { alg: 'EdDSA', typ: ENTRY_NOTE_TYPE, kid: `${wallet.did}#entry-note` };
  const signingInput = `${segment(changes.header?.(header) ?? header)}.${segment(changes.payload?.(payload) ?? payload)}`;
  const signature = await crypto.sign(encoder.encode(signingInput), (changes.signer ?? wallet.key).privateKey);
  return `${signingInput}.${Buffer.from(signature).toString('base64url')}`;
}
