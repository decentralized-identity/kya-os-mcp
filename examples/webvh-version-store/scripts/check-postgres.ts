/**
 * Checks the Postgres records against the did:webvh version store contract on the database
 * DATABASE_URL names, and then what their compare-and-set answers, and writes, for a record that is
 * the version to keep already. It creates the table if it is missing, and leaves the rows the checks
 * make, each for a DID of the run's own.
 */

import pg from 'pg';
import { createWebvhVersionStore } from '@kya-os/mcp';
import { assertWebvhVersionStoreContract, evaluateWebvhVersionStoreContract } from '@kya-os/mcp/delegation/testing';
import { CREATE_WEBVH_VERSIONS_SEEN, postgresWebvhVersionRecords } from '../src/postgres.js';
import { printReport } from './report.js';
import { checkUnchangedRecord } from './unchanged-record.js';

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
  // A row's xmin and ctid change with each version of the row, so they tell whether it was written.
  await checkUnchangedRecord(postgresWebvhVersionRecords(pool), async (did) => {
    const { rows } = await pool.query('SELECT xmin::text AS xmin, ctid::text AS ctid FROM webvh_versions_seen WHERE did = $1', [did]);
    return rows[0];
  });
} finally {
  await pool.end();
}
