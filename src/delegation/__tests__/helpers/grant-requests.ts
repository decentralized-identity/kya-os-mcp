/**
 * Test helper: grant requests made by hand, by the steps REFERENCE-IMPLEMENTATION.md states and not
 * by the library's signer, so a case can change the header or the payload before the server signs.
 * A request a case changes is then signed and wrong in that one member alone.
 */
import { keyOf } from '../../../__tests__/utils/delegation-credentials.js';
import { issuerDidDocument, methodOf } from '../../../__tests__/utils/did-documents.js';
import { NodeCryptoProvider } from '../../../__tests__/utils/node-crypto-provider.js';
import type { AgentIdentity } from '../../../providers/base.js';
import { generateDidKeyFromBase64 } from '../../../utils/did-helpers.js';
import type { DIDDocument } from '../../vc-verifier.types.js';

const crypto = new NodeCryptoProvider();

/** The server most cases ask for, and the wallet they ask. */
export const SHOP = 'did:web:shop.example';
export const WALLET = 'did:webvh:QmWa11etScid1234567891234567891234567891234567:wallet.example';

/** The time every case is read at, in whole seconds since the epoch. */
export const NOW = 1_800_000_000;

/** A server at `did`, with a fresh `#key-1` key its document lists under `assertionMethod`. */
export async function serverAt(did: string = SHOP): Promise<{ key: AgentIdentity; document: DIDDocument }> {
  const key = await keyOf(did, 'key-1');
  return { key, document: issuerDidDocument(methodOf(key)) };
}

/** A fresh agent's DID, an Ed25519 did:key. */
export async function anAgent(): Promise<string> {
  return generateDidKeyFromBase64((await crypto.generateKeyPair()).publicKey);
}

/** The payload of a request by {@link SHOP} for `sub`, which a case may change. */
export function payloadFor(sub: string, changed: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: SHOP,
    aud: [WALLET],
    sub,
    jti: 'AAECAwQFBgcICQoLDA0ODxAR',
    iat: NOW,
    exp: NOW + 300,
    scopes: ['notes:read', 'notes:write'],
    maxGrantSeconds: 2_592_000,
    assurance: [],
    rules: 'kya-person-grant-1',
    ...changed,
  };
}

/** The header of a request `key` signs, which a case may change. */
export function headerOf(key: AgentIdentity, changed: Record<string, unknown> = {}): Record<string, unknown> {
  return { alg: 'EdDSA', typ: 'kya-grant-request+jwt', kid: key.kid, ...changed };
}

/** A JOSE segment: `text`, or the JSON text of a value, in base64url. */
export const segment = (value: unknown): string =>
  Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');

/** The JWS of the two segments, signed by `key`. */
export async function signedBy(key: AgentIdentity, header: unknown, payload: unknown): Promise<string> {
  const input = `${segment(header)}.${segment(payload)}`;
  const signature = await crypto.sign(new TextEncoder().encode(input), key.privateKey);
  return `${input}.${Buffer.from(signature).toString('base64url')}`;
}
