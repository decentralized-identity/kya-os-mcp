/**
 * Checks the Redis records against the did:webvh version store contract on the server REDIS_URL
 * names, and then what their compare-and-set answers for a record that is the version to keep
 * already. It leaves the hashes the checks make, each for a DID of the run's own.
 */

import { createClient } from 'redis';
import { createWebvhVersionStore } from '@kya-os/mcp';
import { assertWebvhVersionStoreContract, evaluateWebvhVersionStoreContract } from '@kya-os/mcp/delegation/testing';
import { redisWebvhVersionRecords } from '../src/redis.js';
import { printReport } from './report.js';
import { checkUnchangedRecord } from './unchanged-record.js';

const url = process.env.REDIS_URL;
if (url === undefined) throw new Error('Set REDIS_URL to a Redis server the check may write hashes to');

const client = await createClient({ url }).connect();
// The same store over a client that is closed, whose every command fails.
const closed = await createClient({ url }).connect();
closed.destroy();
try {
  const report = await evaluateWebvhVersionStoreContract(() => createWebvhVersionStore(redisWebvhVersionRecords(client)), {
    createFailingStore: () => createWebvhVersionStore(redisWebvhVersionRecords(closed)),
  });
  printReport(report);
  assertWebvhVersionStoreContract(report);
  await checkUnchangedRecord(redisWebvhVersionRecords(client));
} finally {
  client.destroy();
}
