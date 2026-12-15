/**
 * A stranger chooses what a record carries, so `readCallRecord` gives a reading, and never throws,
 * for any value of any member: an object with no way to turn it into text, a list, a number, null
 * and a long string, for each member of each event.
 */

import { describe, expect, it } from 'vitest';
import { readCallRecord } from '../../src/delegation/index.js';
import { stoppedRecordId } from '../../src/delegation/call-record-key.js';
import { AGENT, CALL_ID, GRANT, NOW, SERVER_DID, WALLET_DID, allowedPayload, recordOf } from '../call-record/kit.js';

const HOSTILE: Record<string, unknown> = {
  'an object with no way to be text': { toString: null, valueOf: null },
  'a list': ['a', 1],
  'a number': 7,
  'null': null,
  'a long string': 'x'.repeat(3_000),
};

async function payloads(): Promise<Record<string, Record<string, unknown>>> {
  const call = await allowedPayload();
  return {
    'an allowed call': call,
    'a refused call': { ...call, outcome: 'refused', reason: 'delegation_revoked' },
    'a stopped record': { iss: SERVER_DID, aud: WALLET_DID, jti: await stoppedRecordId(GRANT), iat: NOW, grant: GRANT, agent: AGENT.did, event: 'stopped' },
  };
}

describe('readCallRecord, for what a stranger puts in a member', async () => {
  const sets = Object.entries(await payloads());
  for (const [what, base] of sets) {
    for (const member of [...Object.keys(base), 'crit', 'note']) {
      for (const [kind, value] of Object.entries(HOSTILE)) {
        it(`reads ${what} with ${kind} as its ${member}`, async () => {
          const reading = await readCallRecord(recordOf({ ...base, [member]: value }));
          expect(typeof reading.read).toBe('boolean');
        });
      }
    }
  }

  it('reads a call record whose jti and grant are both objects', async () => {
    const [, call] = sets[0]!;
    const reading = await readCallRecord(recordOf({ ...call, jti: HOSTILE['an object with no way to be text'], grant: HOSTILE['a list'] }));
    expect(reading.read).toBe(false);
    expect(CALL_ID).toHaveLength(24);
  });
});
