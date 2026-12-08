/**
 * Checks the Postgres records against the did:webvh version store contract on the database
 * DATABASE_URL names. It creates the table if it is missing, and leaves the rows the contract makes,
 * each for a DID of the run's own.
 */

import pg from 'pg';
import { createWebvhVersionStore } from '@kya-os/mcp';
import { assertWebvhVersionStoreContract, evaluateWebvhVersionStoreContract } from '@kya-os/mcp/delegation/testing';
import { CREATE_WEBVH_VERSIONS_SEEN, postgresWebvhVersionRecords } from '../src/postgres.js';
import { printReport } from './report.js';

const connectionString = process.env.DATABASE_URL;
if (connectionString === undefined) throw new Error('Set DATABASE_URL to a Postgres database the check may create a table in');

const pool = new pg.Pool({ connectionString });
// The same store over a pool that is closed, whose every query fails.
const closed = new pg.Pool({ connectionString });
await closed.end();
try {
  await pool.query(CREATE_WEBVH_VERSIONS_SEEN);
  const report = await evaluateWebvhVersionStoreContract(() => createWebvhVersionStore(postgresWebvhVersionRecords(pool)), {
    createFailingStore: () => createWebvhVersionStore(postgresWebvhVersionRecords(closed)),
  });
  printReport(report);
  assertWebvhVersionStoreContract(report);
} finally {
  await pool.end();
}
