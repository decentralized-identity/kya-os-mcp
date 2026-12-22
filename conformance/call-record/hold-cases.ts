/**
 * The cases of what a wallet holds a record to once it is read ({@link callRecordFault}): the grant
 * the record names, and the time. Each turns on one rule of an allowed call that passes.
 */

import { CALL_RECORD_MAX_AGE_SECONDS, CALL_RECORD_SKEW_SECONDS } from '../../src/delegation/call-record.js';
import type { CallRecordHoldFault, CallRecordGrant } from '../../src/delegation/call-record-faults.js';
import { stoppedRecordId } from '../../src/delegation/call-record-key.js';
import { AGENT, GRANT, HEADER, NOW, SERVER_DID, SERVER_OTHER_DID, WALLET_DID, allowedPayload, changed, recordOf } from './kit.js';

export interface HoldCase {
  readonly id: string;
  readonly description: string;
  readonly record: string;
  /** The grant the wallet holds under the record's `grant`, or none. */
  readonly grant: CallRecordGrant | null;
  /** The wallet's own DID and its clock, in epoch seconds. */
  readonly wallet: string;
  readonly now: number;
  readonly expect: CallRecordHoldFault | null;
}

const HELD: CallRecordGrant = { id: GRANT, audience: SERVER_DID, agent: AGENT.did, scopes: ['notes:read', 'notes:write'], issued: NOW - 3_600 };

export async function holdCases(): Promise<HoldCase[]> {
  const call = await allowedPayload();
  const stopped = { iss: SERVER_DID, aud: WALLET_DID, jti: await stoppedRecordId(GRANT), iat: NOW, grant: GRANT, agent: AGENT.did, event: 'stopped' };
  const make = (id: string, description: string, payload: Record<string, unknown>, expect: CallRecordHoldFault | null, more: Partial<HoldCase> = {}, header?: Record<string, unknown>): HoldCase =>
    ({ id, description, record: recordOf(payload, header), grant: HELD, wallet: WALLET_DID, now: NOW, expect, ...more });
  return [
    make('allowed', 'An allowed call under the grant it names, now.', call, null),
    make('stopped', 'A stopped record.', stopped, null),
    make('refused-for-a-scope-the-grant-lacks', 'A refused call may name a scope the grant does not cover: that is why it was refused.', changed(call, { outcome: 'refused', reason: 'insufficient_scope', scopes: ['notes:delete'] }), null),
    make('unknown-grant', 'A grant the wallet does not hold.', call, 'unknown_grant', { grant: null }),
    make('another-grant-id', 'A grant the wallet holds under another id.', call, 'unknown_grant', { grant: { ...HELD, id: 'urn:uuid:00000000-0000-4000-8000-000000000000' } }),
    make('server-other-did', "An iss that is another DID the server has, not the grant's audience: the answer is that of an unknown grant.", changed(call, { iss: SERVER_OTHER_DID }), 'unknown_grant', {}, { ...HEADER, kid: `${SERVER_OTHER_DID}#key-1` }),
    make('another-wallet', 'An aud that is another wallet.', changed(call, { aud: 'did:web:other-wallet.example' }), 'unknown_grant'),
    make('another-agent', 'An agent the grant is not for.', call, 'wrong_agent', { grant: { ...HELD, agent: 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH' } }),
    make('allowed-scope-not-granted', 'An allowed call for a scope the grant does not cover.', changed(call, { scopes: ['notes:delete'] }), 'scope_not_granted'),
    make('allowed-scopes-all-covered', 'An allowed call that needed two scopes, both covered.', changed(call, { scopes: ['notes:read', 'notes:write'] }), null),
    make('allowed-one-scope-not-covered', 'An allowed call that needed two scopes, of which the grant covers one.', changed(call, { scopes: ['notes:delete', 'notes:read'] }), 'scope_not_granted'),
    make('allowed-scope-only-by-prefix', "A scope the grant covers only as a prefix is not covered: a wallet's grant has exact scopes alone, since a request asks for none with a wildcard.", changed(call, { scopes: ['notes:read.all'] }), 'scope_not_granted'),
    make('ahead-by-the-skew', 'An iat 120 seconds ahead of the wallet\'s clock.', changed(call, { iat: NOW + CALL_RECORD_SKEW_SECONDS }), null),
    make('ahead-past-the-skew', 'An iat 121 seconds ahead.', changed(call, { iat: NOW + CALL_RECORD_SKEW_SECONDS + 1 }), 'not_yet_valid'),
    make('as-old-as-taken', 'An iat 24 hours behind.', changed(call, { iat: NOW - CALL_RECORD_MAX_AGE_SECONDS }), null, { grant: { ...HELD, issued: NOW - 2 * CALL_RECORD_MAX_AGE_SECONDS } }),
    make('older-than-taken', 'An iat 24 hours and a second behind.', changed(call, { iat: NOW - CALL_RECORD_MAX_AGE_SECONDS - 1 }), 'too_old', { grant: { ...HELD, issued: NOW - 2 * CALL_RECORD_MAX_AGE_SECONDS } }),
    make('before-the-grant-by-the-skew', 'An iat 120 seconds before the grant was issued, as a server whose clock is behind the wallet\'s makes the first record of a grant.', changed(call, { iat: NOW - 3_600 - CALL_RECORD_SKEW_SECONDS }), null),
    make('before-the-grant-past-the-skew', 'An iat 121 seconds before the grant was issued.', changed(call, { iat: NOW - 3_600 - CALL_RECORD_SKEW_SECONDS - 1 }), 'before_grant'),
    make('before-the-grant', 'An iat before the grant was issued.', changed(call, { iat: NOW - 7_200 }), 'before_grant', { grant: { ...HELD, issued: NOW - 3_600 } }),
  ];
}
