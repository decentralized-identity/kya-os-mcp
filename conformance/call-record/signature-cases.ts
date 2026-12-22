/**
 * The cases of the signature check of a call record: the DID document of the server, as a resolver
 * returns it, and what the check of a record against it comes to. Each turns on one rule: the key must
 * be listed under `assertionMethod`, publish a usable key, not be of small order, and have signed it.
 */

import { forgedJws, IDENTITY } from '../../src/__tests__/utils/small-order.js';
import { AGENT, OTHER, SERVER_DID, SERVER_JWK, SERVER_KID, allowedPayload, compact, recordOf } from './kit.js';

export interface SignatureCase {
  readonly id: string;
  readonly description: string;
  readonly record: string;
  /** The document the resolver returns for the server's DID, or `null` where it cannot be read. */
  readonly document: Record<string, unknown> | null;
  /** Whether the record is read first: it is, and a record that is no record asks for no document. */
  readonly asksForDocument: boolean;
  readonly expect: { readonly valid: true } | { readonly valid: false; readonly code: string; readonly transient: boolean };
}

const { kid: _kid, ...PUBLISHED } = SERVER_JWK;
const method = (jwk: Record<string, unknown> | undefined) => ({ id: SERVER_KID, type: 'JsonWebKey2020', controller: SERVER_DID, ...(jwk === undefined ? {} : { publicKeyJwk: jwk }) });
const documentOf = (members: Record<string, unknown>) => ({ id: SERVER_DID, ...members });
const LISTED = documentOf({ verificationMethod: [method(PUBLISHED)], assertionMethod: [SERVER_KID] });

export async function signatureCases(): Promise<SignatureCase[]> {
  const call = await allowedPayload();
  const record = recordOf(call);
  const [header, payload, signature] = record.split('.') as [string, string, string];
  const changed = Buffer.from(JSON.stringify({ ...call, scopes: ['notes:delete'] })).toString('base64url');
  const make = (id: string, description: string, jws: string, document: Record<string, unknown> | null, expect: SignatureCase['expect'], asksForDocument = true): SignatureCase =>
    ({ id, description, record: jws, document, asksForDocument, expect });
  const refused = (code: string, transient = false) => ({ valid: false as const, code, transient });
  return [
    make('listed-key', 'A record signed by the key the document lists under assertionMethod.', record, LISTED, { valid: true }),
    make('another-key', 'A record signed by a key the document does not list.', recordOf(call, undefined, OTHER), LISTED, refused('invalid_proof')),
    make('changed-after-signing', 'A record whose payload changed after it was signed.', `${header}.${changed}.${signature}`, LISTED, refused('invalid_proof')),
    make('key-for-signing-in', 'A key the document lists under authentication and not assertionMethod.', record, documentOf({ verificationMethod: [method(PUBLISHED)], authentication: [SERVER_KID] }), refused('key_not_authorized')),
    make('kid-not-listed', 'A document that lists no method of the kid.', record, documentOf({ verificationMethod: [], assertionMethod: [] }), refused('key_not_authorized')),
    make('method-with-no-key', 'A method under assertionMethod that publishes no key.', record, documentOf({ verificationMethod: [method(undefined)], assertionMethod: [SERVER_KID] }), refused('did_invalid')),
    make('key-of-small-order', 'The identity point as the published key, under which one signature holds for every record.', forgedJws({ alg: 'EdDSA', typ: 'kya-call-record+jwt', kid: SERVER_KID }, Buffer.from(payload, 'base64url').toString()), documentOf({ verificationMethod: [method({ kty: 'OKP', crv: 'Ed25519', x: Buffer.from(IDENTITY).toString('base64url') })], assertionMethod: [SERVER_KID] }), refused('did_invalid')),
    make('document-unavailable', 'A document that cannot be read: a later try may find it.', record, null, refused('did_unavailable', true)),
    make('not-a-record', 'Text that is no record: no document is asked for.', compact('{}', '{}'), LISTED, refused('invalid_proof'), false),
    make('agent-as-iss', 'A record in the format whose issuer is the agent, a did:key, is refused as no record, since an issuer names a host.', recordOf({ ...call, iss: AGENT.did }), LISTED, refused('invalid_proof'), false),
  ];
}
