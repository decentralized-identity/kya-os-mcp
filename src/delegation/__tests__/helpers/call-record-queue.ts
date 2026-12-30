/**
 * Test helper: records as they wait in a sender's store, of text that only looks signed. A case that
 * is about whose turn it is needs thousands of them, and no signature.
 */
import { vi } from 'vitest';
import { callRecordRow, type CallRecordRow } from '../../index.js';
import { NOW } from './grant-requests.js';

/** The DID of the server or wallet `name`. */
export const didOf = (name: string): string => `did:web:${name}.example`;

let made = 0;
/** What waits of `server` for `wallet`, since the moment `at` it tells of. */
export function rowOf(server: string, wallet = 'wallet', at = NOW, event: CallRecordRow['event'] = 'call', padding = 0): CallRecordRow {
  made += 1;
  const record = { iss: didOf(server), aud: didOf(wallet), jti: `jti-${made}`, iat: at, grant: `urn:example:${made}`, event, padding: 'x'.repeat(padding) };
  return callRecordRow(`e30.${Buffer.from(JSON.stringify(record)).toString('base64url')}.c2ln`, at);
}

export const rowsOf = (count: number, ...what: Parameters<typeof rowOf>): CallRecordRow[] => Array.from({ length: count }, () => rowOf(...what));

/** What the record in `jws` says. */
export const saidIn = (jws: string) =>
  JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString('utf8')) as { iss: string; aud: string; jti: string; grant: string; event: string; iat: number };

/** The name of the server whose records are in a request. */
export const serverOf = ({ records }: { readonly records: readonly string[] }): string => saidIn(records[0]!).iss.slice('did:web:'.length, -'.example'.length);

/** Lets fake time go by, a second at a time, until `done` or for `most` seconds. How many went by, or `Infinity`. */
export async function secondsUntil(done: () => boolean, most: number, each?: (second: number) => unknown): Promise<number> {
  for (let second = 0; second < most; second += 1) {
    if (done()) return second;
    await each?.(second);
    await vi.advanceTimersByTimeAsync(1_000);
  }
  return done() ? most : Infinity;
}

/** Lets `seconds` of fake time go by, with what `each` does as every one of them begins. */
export async function letPass(seconds: number, each?: (second: number) => unknown): Promise<void> {
  await secondsUntil(() => false, seconds, each);
}
