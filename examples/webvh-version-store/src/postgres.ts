/**
 * The did:webvh versions a deployment has seen, in a Postgres table: one row for each DID, which
 * every process of the deployment reads and writes on the primary.
 */

import type { Pool } from 'pg';
import type { WebvhVersionRecords } from '@kya-os/mcp';

/**
 * The table, created once, as a migration does. `number` is an `integer`, which the driver reads
 * as a JavaScript number; a `bigint` column reads as a string, which the store refuses to read.
 */
export const CREATE_WEBVH_VERSIONS_SEEN = `
  CREATE TABLE IF NOT EXISTS webvh_versions_seen (
    did text PRIMARY KEY,
    number integer NOT NULL CHECK (number > 0),
    version_id text NOT NULL,
    deactivated boolean NOT NULL
  )`;

/**
 * Records in `webvh_versions_seen`, through `pool`, a pool of connections to the primary. Each
 * compare-and-set is one statement: an insert that does nothing when the DID has a row, or an
 * update of the row only while it holds the version read.
 */
export function postgresWebvhVersionRecords(pool: Pool): WebvhVersionRecords {
  return {
    async read(did) {
      const { rows } = await pool.query<{ number: number; version_id: string; deactivated: boolean }>(
        'SELECT number, version_id, deactivated FROM webvh_versions_seen WHERE did = $1',
        [did],
      );
      const row = rows[0];
      return row === undefined ? undefined : { number: row.number, versionId: row.version_id, deactivated: row.deactivated };
    },
    async compareAndSet(did, expected, next) {
      const result =
        expected === undefined
          ? await pool.query(
              `INSERT INTO webvh_versions_seen (did, number, version_id, deactivated) VALUES ($1, $2, $3, $4)
               ON CONFLICT (did) DO NOTHING`,
              [did, next.number, next.versionId, next.deactivated],
            )
          : await pool.query(
              `UPDATE webvh_versions_seen SET number = $2, version_id = $3, deactivated = $4
               WHERE did = $1 AND version_id = $5`,
              [did, next.number, next.versionId, next.deactivated, expected.versionId],
            );
      return result.rowCount === 1;
    },
  };
}
