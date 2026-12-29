/**
 * Test helper: grant reports made by hand, by the steps REFERENCE-IMPLEMENTATION.md states and not by
 * the library's signer, so a case can change the header or the payload before the server signs.
 */
import type { AgentIdentity } from '../../../providers/base.js';
import { NOW, SHOP, WALLET } from './grant-requests.js';

/** The person whose grant is reported, and the grant's id. */
export const PERSON = 'did:webvh:QmPers0nScid123456789123456789123456789123456:people.example:e:7';
export const GRANT = 'urn:uuid:6f1c2f0a-6d0e-4c0b-9d0f-0a4f4c1b2d3e';
/** The one event a report has, as the text states it. */
export const EVENT = 'https://kya-os.org/ns/event/grant-reported/v1';

/** The payload of a report by {@link SHOP}, which a case may change. */
export function reportPayload(changed: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: SHOP,
    aud: WALLET,
    jti: 'AAECAwQFBgcICQoLDA0ODxAR',
    iat: NOW,
    sub_id: { format: 'jwt_id', iss: PERSON, jti: GRANT },
    events: { [EVENT]: { reason: 'too_many_calls' } },
    ...changed,
  };
}

/** The header of a report `key` signs, which a case may change. */
export function reportHeader(key: AgentIdentity, changed: Record<string, unknown> = {}): Record<string, unknown> {
  return { alg: 'EdDSA', typ: 'secevent+jwt', kid: key.kid, ...changed };
}
