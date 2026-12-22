/**
 * The cases of the call record vectors: each record, as a wallet receives it, and what a reader makes
 * of it. A refused record is one rule away from an accepted one, so that it fails for that rule and no
 * other. Each is held to the fault the reference reads it with, in `__tests__/call-record-vectors.test.ts`.
 */

import { CALL_RECORD_REASONS, type CallRecordReadFault } from '../../src/delegation/call-record.js';
import { stoppedRecordId } from '../../src/delegation/call-record-key.js';
import { base64urlEncodeFromString } from '../../src/utils/base64.js';
import { AGENT, CALL_ID, GRANT, HEADER, NOW, SERVER_DID, SERVER_KID, WALLET_DID, allowedPayload, changed, compact, recordOf } from './kit.js';

export interface ReadCase {
  readonly id: string;
  readonly description: string;
  /** The record as it arrives: a string, or what is no string. */
  readonly record: unknown;
  /** What a reader makes of it: the members it reads, or the fault, with the member it names. */
  readonly expect: { readonly read: true; readonly record: Record<string, unknown> } | { readonly read: false; readonly fault: CallRecordReadFault; readonly member?: string };
}

const refused = (fault: CallRecordReadFault, member?: string) => ({ read: false as const, fault, ...(member === undefined ? {} : { member }) });
const ok = (payload: Record<string, unknown>, kid = SERVER_KID) => ({ read: true as const, record: { ...payload, kid } });

/** A signature of 64 bytes and the segment a record has for it. */
const SIGNED = (record: string): string[] => record.split('.');

export async function readCases(): Promise<ReadCase[]> {
  const call = await allowedPayload();
  const stopped = { iss: SERVER_DID, aud: WALLET_DID, jti: await stoppedRecordId(GRANT), iat: NOW, grant: GRANT, agent: AGENT.did, event: 'stopped' };
  const record = recordOf(call);
  const [header, payload, signature] = SIGNED(record) as [string, string, string];
  const cases: ReadCase[] = [
    { id: 'allowed-call', description: 'An allowed call.', record, expect: ok(call) },
    ...CALL_RECORD_REASONS.map((reason) => {
      const refusedCall = changed(call, { outcome: 'refused', reason });
      return { id: `refused-call-${reason}`, description: `A call refused as ${reason}.`, record: recordOf(refusedCall), expect: ok(refusedCall) };
    }),
    { id: 'stopped', description: 'The business stopped the agent: the record has no scopes, outcome or args, and the jti of the grant.', record: recordOf(stopped), expect: ok(stopped) },
    { id: 'unknown-member-ignored', description: 'A member the format does not name is ignored, and not in what is read.', record: recordOf(changed(call, { note: 'added by a server' })), expect: ok(call) },
    { id: 'unknown-member-ignored-stopped', description: 'The same of a stopped record.', record: recordOf(changed(stopped, { note: 'x' })), expect: ok(stopped) },
    { id: 'form-not-a-string', description: 'A record that is no string.', record: 42, expect: refused('form') },
    { id: 'form-two-segments', description: 'Two segments.', record: `${header}.${payload}`, expect: refused('form') },
    { id: 'form-four-segments', description: 'Four segments.', record: `${record}.${signature}`, expect: refused('form') },
    { id: 'form-short-signature', description: 'A signature of 63 bytes.', record: compact(JSON.stringify(HEADER), JSON.stringify(call), new Uint8Array(63)), expect: refused('form') },
    { id: 'form-padded-segment', description: 'A segment with base64 padding, which RFC 7515 does not write.', record: `${header}=.${payload}.${signature}`, expect: refused('form') },
    { id: 'form-header-not-json', description: 'A header that is not JSON.', record: compact('not json', JSON.stringify(call)), expect: refused('form') },
    { id: 'form-payload-is-a-list', description: 'A payload that is a list.', record: compact(JSON.stringify(HEADER), '[]'), expect: refused('form') },
    { id: 'form-duplicate-member', description: 'A payload that names `outcome` twice.', record: compact(JSON.stringify(HEADER), JSON.stringify(call).replace('"outcome":"allowed"', '"outcome":"refused","outcome":"allowed"')), expect: refused('form') },
    { id: 'too-long', description: 'A record of 4,097 characters.', record: `${header}.${base64urlEncodeFromString(JSON.stringify(changed(call, { note: 'x'.repeat(4_097) })))}.${signature}`, expect: refused('too_long') },
    { id: 'header-other-algorithm', description: 'A header whose alg is ES256.', record: recordOf(call, { ...HEADER, alg: 'ES256' }), expect: refused('header') },
    { id: 'header-other-type', description: 'A header whose typ is the grant request\'s.', record: recordOf(call, { ...HEADER, typ: 'kya-grant-request+jwt' }), expect: refused('header') },
    { id: 'header-no-type', description: 'A header with no typ, and so two members.', record: recordOf(call, { alg: 'EdDSA', kid: SERVER_KID }), expect: refused('header') },
    { id: 'header-member-of-its-own', description: 'A header with a fourth member, `crit`.', record: recordOf(call, { ...HEADER, crit: ['b64'] }), expect: refused('header') },
    { id: 'kid-of-another-did', description: "A kid that is a method of another DID's.", record: recordOf(call, { ...HEADER, kid: 'did:web:other.example#key-1' }), expect: refused('kid') },
    { id: 'kid-with-no-name', description: 'A kid whose method has no name.', record: recordOf(call, { ...HEADER, kid: `${SERVER_DID}#` }), expect: refused('kid') },
    { id: 'event-unknown', description: 'An event the format does not name refuses that record, and no other.', record: recordOf(changed(call, { event: 'revoked' })), expect: refused('unknown_event') },
    { id: 'event-missing', description: 'A payload with no event.', record: recordOf(changed(call, { event: undefined })), expect: refused('member', 'event') },
    { id: 'event-not-a-name', description: 'An event that is no text.', record: recordOf(changed(call, { event: 3 })), expect: refused('unknown_event') },
  ];
  const memberCase = (id: string, description: string, changes: Record<string, unknown>, member: string, base = call) =>
    cases.push({ id: `member-${id}`, description, record: recordOf(changed(base, changes)), expect: refused('member', member) });
  memberCase('iss-no-host', 'An iss that names no host.', { iss: 'did:key:z6Mk' }, 'iss');
  memberCase('iss-missing', 'No iss.', { iss: undefined }, 'iss');
  memberCase('aud-is-a-list', 'An aud that is a list, as a request has.', { aud: [WALLET_DID] }, 'aud');
  memberCase('aud-with-a-path', 'A wallet DID with a path.', { aud: `${WALLET_DID}/x` }, 'aud');
  memberCase('jti-short', 'A call id of 23 characters.', { jti: CALL_ID.slice(1) }, 'jti');
  memberCase('jti-long', 'A call id of 25 characters.', { jti: `${CALL_ID}A` }, 'jti');
  memberCase('stopped-jti-of-a-call', 'A stopped record with the id of a call.', { jti: CALL_ID }, 'jti', stopped);
  memberCase('stopped-jti-of-another-grant', 'A stopped record with the id of another grant.', { jti: await stoppedRecordId('urn:uuid:00000000-0000-4000-8000-000000000000') }, 'jti', stopped);
  memberCase('iat-fraction', 'An iat that is no whole number.', { iat: NOW + 0.5 }, 'iat');
  memberCase('iat-negative', 'A negative iat.', { iat: -1 }, 'iat');
  memberCase('grant-empty', 'A grant with no characters.', { grant: '' }, 'grant');
  memberCase('grant-bare-uuid', "A grant that is a UUID bare, as a runtime keeps it for its own store: a record names the credential's own id, `urn:uuid:` and the UUID.", { grant: '3f2b8c64-5d1e-4a7b-9c0d-1e2f3a4b5c6d' }, 'grant');
  memberCase('grant-bare-uuid-capitals', 'The same in capitals.', { grant: '3F2B8C64-5D1E-4A7B-9C0D-1E2F3A4B5C6D' }, 'grant');
  memberCase('agent-not-did-key', 'An agent that is no did:key.', { agent: 'did:web:agent.example' }, 'agent');
  memberCase('scopes-wildcard', 'A scope with a wildcard.', { scopes: ['notes:*'] }, 'scopes');
  memberCase('scopes-is-a-tool-name', 'A scope that is only a name, with no action.', { scopes: ['save_note'] }, 'scopes');
  memberCase('scopes-not-a-list', 'One scope as text, as a record had it before a call could need several.', { scopes: 'notes:write' }, 'scopes');
  memberCase('scopes-empty', 'No scope: a call that needed none has no record.', { scopes: [] }, 'scopes');
  memberCase('scopes-out-of-order', 'Scopes out of order.', { scopes: ['notes:write', 'notes:read'] }, 'scopes');
  memberCase('scopes-twice', 'A scope twice.', { scopes: ['notes:read', 'notes:read'] }, 'scopes');
  memberCase('scopes-seventeen', 'Seventeen scopes.', { scopes: Array.from({ length: 17 }, (_, n) => `notes:${String.fromCharCode(97 + n)}`) }, 'scopes');
  memberCase('scopes-missing', 'No scopes member.', { scopes: undefined }, 'scopes');
  memberCase('outcome-unknown', 'An outcome that is neither allowed nor refused.', { outcome: 'maybe' }, 'outcome');
  memberCase('refused-with-no-reason', 'A refused call with no reason.', { outcome: 'refused' }, 'reason');
  memberCase('refused-with-another-reason', 'A refused call with a reason not on the list.', { outcome: 'refused', reason: 'audience_mismatch' }, 'reason');
  memberCase('refused-because-the-proof-failed', "A refused call whose reason is invalid_proof: a record is made only once the agent's proof of the call verified, so it never says the agent tried.", { outcome: 'refused', reason: 'invalid_proof' }, 'reason');
  memberCase('refused-because-the-proof-is-not-the-holders', 'A refused call whose reason is holder_binding_failed.', { outcome: 'refused', reason: 'holder_binding_failed' }, 'reason');
  memberCase('allowed-with-a-reason', 'An allowed call that has a reason.', { reason: 'delegation_revoked' }, 'reason');
  memberCase('stopped-with-scopes', 'A stopped record that has scopes.', { scopes: ['notes:write'] }, 'scopes', stopped);
  memberCase('args-short', 'An args of 42 characters.', { args: String(call.args).slice(1) }, 'args');
  memberCase('args-long', 'An args of 44 characters.', { args: `${String(call.args)}A` }, 'args');
  memberCase('args-spare-bits', 'An args whose last character has bits past the 32 bytes set, so another text for the same bytes.', { args: `${String(call.args).slice(0, 42)}B` }, 'args');
  memberCase('args-missing', 'No args.', { args: undefined }, 'args');
  const critCase = (id: string, description: string, changes: Record<string, unknown>, member: string, fault: CallRecordReadFault = 'crit') =>
    cases.push({ id: `crit-${id}`, description, record: recordOf(changed(call, changes)), expect: refused(fault, member) });
  critCase('names-unknown-member', 'A member the format does not name, which `crit` names: a reader must understand it, and this one understands none.', { note: 'x', crit: ['note'] }, 'note');
  critCase('names-absent-member', 'A `crit` that names a member the payload does not have.', { crit: ['note'] }, 'note');
  critCase('names-defined-member', 'A `crit` that names a member the format defines.', { crit: ['scopes'] }, 'scopes');
  critCase('names-itself', 'A `crit` that names `crit`.', { crit: ['crit'] }, 'crit');
  critCase('empty', 'An empty `crit`.', { crit: [] }, 'crit');
  critCase('not-a-list', 'A `crit` that is no list.', { crit: 'note' }, 'crit');
  critCase('twice', 'A `crit` that names one member twice.', { note: 'x', crit: ['note', 'note'] }, 'crit');
  return cases;
}
