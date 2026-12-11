/**
 * Checks of the records that the store contract cannot make through a store: what `compareAndSet`
 * answers when the record read is the version to keep already. A store makes that call for every
 * log that has not changed since a verifier last saw it, and a store whose read is behind the
 * record makes it with the older record, which must not be taken for the one kept.
 */

import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import type { SeenWebvhVersion, WebvhVersionRecords } from '@kya-os/mcp';

/** The record kept for `did`, with its three fields alone. */
async function kept(records: WebvhVersionRecords, did: string): Promise<Partial<SeenWebvhVersion>> {
  const record = await records.read(did);
  return { number: record?.number, versionId: record?.versionId, deactivated: record?.deactivated };
}

/**
 * Runs the checks against `records`, over a DID of the run's own, prints each, and throws at the
 * first that fails. `written`, where the storage has such a thing, answers a value that changes
 * each time the record of a DID is written, such as the version of its row.
 */
export async function checkUnchangedRecord(records: WebvhVersionRecords, written?: (did: string) => Promise<unknown>): Promise<void> {
  const did = `did:webvh:QmUnchanged${randomUUID().replaceAll('-', '')}:check.example`;
  const first: SeenWebvhVersion = { number: 1, versionId: '1-a', deactivated: false };
  const second: SeenWebvhVersion = { number: 2, versionId: '2-a', deactivated: false };
  const deactivated: SeenWebvhVersion = { ...second, deactivated: true };

  assert.equal(await records.compareAndSet(did, undefined, first), true, 'compareAndSet kept no first record');
  const before = await written?.(did);
  assert.equal(await records.compareAndSet(did, first, first), true, 'compareAndSet answered other than true for the record kept, as the version to keep');
  assert.deepEqual(await kept(records, did), first);
  if (written === undefined) {
    console.log('pass  answers true for the record kept, when it is the version to keep');
  } else {
    assert.deepEqual(await written(did), before, 'compareAndSet wrote the record, though it was the version to keep already');
    console.log('pass  answers true for the record kept, when it is the version to keep, and writes nothing');
  }

  assert.equal(await records.compareAndSet(did, first, second), true, 'compareAndSet kept no later version over the record read');
  assert.equal(await records.compareAndSet(did, first, first), false, 'compareAndSet answered true for a record behind the one kept, as a read behind the record asks');
  assert.deepEqual(await kept(records, did), second);
  console.log('pass  answers false for a record behind the one kept, and keeps the one kept');

  assert.equal(await records.compareAndSet(did, second, deactivated), true, 'compareAndSet kept no deactivation of the version kept');
  assert.deepEqual(await kept(records, did), deactivated, 'compareAndSet answered true for a deactivation of the version kept, and wrote none');
  console.log('pass  writes a deactivation of the version kept, which differs from it in that alone');
}
