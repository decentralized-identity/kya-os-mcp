/**
 * The did:webvh versions a deployment has seen, in a Postgres table: one row for each DID, which
 * every process of the deployment reads and writes on the primary.
 */

import type { Pool } from 'pg';
import type { SeenWebvhVersion, WebvhVersionRecords } from '@kya-os/mcp';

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

/** Whether `kept`, the record read, is `next`, the version to keep, already. */
function unchanged(kept: SeenWebvhVersion, next: SeenWebvhVersion): boolean {
  return kept.versionId === next.versionId && kept.number === next.number && kept.deactivated === next.deactivated;
}

/**
 * Records in `webvh_versions_seen`, through `pool`, a pool of connections to the primary. Each
 * compare-and-set is one statement: an insert that does nothing when the DID has a row, an update
 * of the row only while it holds the version read, or, when the version read is the version to keep
 * already, a comparison that writes nothing.
 *
 * Most resolutions are of a log that has not changed since a verifier last saw it, and an update
 * that changes nothing still writes a new version of the row, and its WAL, for vacuum to clear
 * later. The comparison reads the row by its key and writes none of that. It answers only on the
 * primary: on a standby, which can be behind, it throws, so a pool that sends its reads to a standby
 * fails the call, and the DID is refused as unavailable, rather than take the standby's older record
 * for the one kept.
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
      if (expected === undefined) {
        const inserted = await pool.query(
          `INSERT INTO webvh_versions_seen (did, number, version_id, deactivated) VALUES ($1, $2, $3, $4)
           ON CONFLICT (did) DO NOTHING`,
          [did, next.number, next.versionId, next.deactivated],
        );
        return inserted.rowCount === 1;
      }
      if (unchanged(expected, next)) {
        const { rows } = await pool.query<{ standby: boolean; kept: boolean }>(
          `SELECT pg_is_in_recovery() AS standby,
                  EXISTS (
                    SELECT 1 FROM webvh_versions_seen
                    WHERE did = $1 AND number = $2 AND version_id = $3 AND deactivated = $4
                  ) AS kept`,
          [did, next.number, next.versionId, next.deactivated],
        );
        const row = rows[0];
        if (row === undefined || row.standby !== false) {
          throw new Error('The did:webvh version record was compared on a standby, which can be behind: point the pool at the primary');
        }
        return row.kept === true;
      }
      const updated = await pool.query(
        `UPDATE webvh_versions_seen SET number = $2, version_id = $3, deactivated = $4
         WHERE did = $1 AND version_id = $5`,
        [did, next.number, next.versionId, next.deactivated, expected.versionId],
      );
      return updated.rowCount === 1;
    },
  };
}
