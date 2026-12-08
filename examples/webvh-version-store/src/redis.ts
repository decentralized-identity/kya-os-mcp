/**
 * The did:webvh versions a deployment has seen, in Redis: one hash for each DID, which every process
 * of the deployment reads and writes on the primary.
 */

import type { WebvhVersionRecords } from '@kya-os/mcp';

/**
 * Keeps ARGV[2..4] in the hash KEYS[1] if its versionId is still ARGV[1], or if it has none when
 * ARGV[1] is empty. Redis runs a script whole, so no other command comes between the read and the
 * write.
 */
const COMPARE_AND_SET = `
local kept = redis.call('HGET', KEYS[1], 'versionId')
if (kept or '') ~= ARGV[1] then return 0 end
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
