/**
 * The cases of the record keys, the tags and the id of a stopped record: what an implementation
 * derives from the secret, and what a revealed key checks.
 */

import { callRecordArgs, callRecordKey, stoppedRecordId } from '../../src/delegation/call-record-key.js';
import { base64urlEncodeFromBytes } from '../../src/utils/base64.js';
import { ARGUMENTS, CALL_ID, GRANT, SECRET, SERVER_DID } from './kit.js';

export interface KeyCase {
  readonly id: string;
  readonly description: string;
  readonly of: { readonly iss: string; readonly grant: string; readonly jti: string };
  /** The record key the derivation gives, base64url. */
  readonly key: string;
}

export interface TagCase {
  readonly id: string;
  readonly description: string;
  /** The arguments of the call, as JSON. */
  readonly arguments: unknown;
  /** The key revealed for the record, and the `args` it makes of the arguments. */
  readonly key: string;
  readonly args: string;
  /** Whether the key checks `args` against the arguments. */
  readonly matches: boolean;
}

const OF = { iss: SERVER_DID, grant: GRANT, jti: CALL_ID };

export async function keyCases(): Promise<KeyCase[]> {
  const entry = async (id: string, description: string, of: KeyCase['of']): Promise<KeyCase> => ({ id, description, of, key: await callRecordKey(SECRET, of) });
  return [
    await entry('record', 'The key of one record.', OF),
    await entry('other-call', 'Another jti gives another key.', { ...OF, jti: 'AQIDBAUGBwgJCgsMDQ4PEBES' }),
    await entry('other-grant', 'Another grant gives another key.', { ...OF, grant: 'urn:uuid:00000000-0000-4000-8000-000000000000' }),
    await entry('other-server', 'Another iss gives another key.', { ...OF, iss: 'did:web:records.server.example.com' }),
    await entry('longest-members', 'A grant and an iss of 2,048 characters each: the info is a hash of the members, since OpenSSL takes at most 1,024 bytes of it.', { iss: `did:web:${'a'.repeat(2040)}`, grant: `urn:x:${'g'.repeat(2042)}`, jti: CALL_ID }),
    await entry('split-after-one-character', 'Each member is prefixed by its length, so moving a character from the grant to the end of the iss changes the key.', { iss: `${SERVER_DID}u`, grant: GRANT.slice(1), jti: CALL_ID }),
  ];
}

export async function tagCases(): Promise<TagCase[]> {
  const key = await callRecordKey(SECRET, OF);
  const other = await callRecordKey(SECRET, { ...OF, jti: 'AQIDBAUGBwgJCgsMDQ4PEBES' });
  const args = await callRecordArgs(key, ARGUMENTS);
  const make = async (id: string, description: string, using: string, callArguments: unknown, matches: boolean): Promise<TagCase> =>
    ({ id, description, arguments: callArguments, key: using, args, matches });
  return [
    await make('revealed-key', 'The key revealed for the record checks the arguments of the call.', key, ARGUMENTS, true),
    await make('members-in-another-order', 'The arguments in another order of members: the JCS form is the same.', key, { done: false, note: 'buy milk' }, true),
    await make('other-arguments', 'Other arguments do not match.', key, { note: 'buy bread', done: false }, false),
    await make('key-of-another-record', 'The key of another record opens nothing of this one.', other, ARGUMENTS, false),
    await make('key-of-no-bytes', 'A key that is not 32 bytes matches nothing.', base64urlEncodeFromBytes(new Uint8Array(16)), ARGUMENTS, false),
  ];
}

export async function stoppedIds(): Promise<{ readonly grant: string; readonly jti: string }[]> {
  return Promise.all([GRANT, 'urn:uuid:00000000-0000-4000-8000-000000000000'].map(async (grant) => ({ grant, jti: await stoppedRecordId(grant) })));
}
