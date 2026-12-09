/**
 * The did:webvh versions a deployment has seen, in Redis: one hash for each DID, which every process
 * of the deployment reads and writes on the primary.
 */

import type { WebvhVersionRecords } from '@kya-os/mcp';

/**
 * Keeps ARGV[2..4] in the hash KEYS[1] if its versionId is still ARGV[1], or if it has none when
 * ARGV[1] is empty. Redis runs a script whole, so no other command comes between the read and the
 * write. When the hash holds ARGV[2..4] already, the script answers 1 and writes nothing, so a log
 * that has not changed since a verifier last saw it, as most have not, adds nothing to the append-only
 * file or to what the replicas are sent.
 *
 * The first line makes it a script that may write, which Redis 7 and later run on the primary alone:
 * a read-only replica, which can be behind, refuses it with READONLY before it reads the hash,
 * whether or not it would have written. Without that line a replica runs the script as far as its
 * first write, and would answer 1 for its older hash where nothing is written. Redis 6 and earlier
 * refuse a script that begins with the line.
 */
const COMPARE_AND_SET = `#!lua
local kept = redis.call('HMGET', KEYS[1], 'versionId', 'number', 'deactivated')
if (kept[1] or '') ~= ARGV[1] then return 0 end
if kept[1] == ARGV[3] and kept[2] == ARGV[2] and kept[3] == ARGV[4] then return 1 end
redis.call('HSET', KEYS[1], 'number', ARGV[2], 'versionId', ARGV[3], 'deactivated', ARGV[4])
return 1`;

/** The commands the records send, as a node-redis client has them. */
export interface RedisHashCommands {
  hGetAll(key: string): Promise<Record<string, string>>;
  eval(script: string, options: { keys: string[]; arguments: string[] }): Promise<unknown>;
}

/** Records in the hashes `<prefix><did>`, through `client`, connected to the primary. */
export function redisWebvhVersionRecords(client: RedisHashCommands, prefix = 'webvh:versions-seen:'): WebvhVersionRecords {
  return {
    async read(did) {
      const hash = await client.hGetAll(prefix + did);
      if (hash.versionId === undefined) return undefined;
      return { number: Number(hash.number), versionId: hash.versionId, deactivated: hash.deactivated === '1' };
    },
    async compareAndSet(did, expected, next) {
      const kept = await client.eval(COMPARE_AND_SET, {
        keys: [prefix + did],
        arguments: [expected?.versionId ?? '', String(next.number), next.versionId, next.deactivated ? '1' : '0'],
      });
      return kept === 1;
    },
  };
}
