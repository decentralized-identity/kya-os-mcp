/**
 * Records in the Durable Objects of {@link WebvhVersionSeen}, for the Worker to make its store over:
 * the object named for each DID holds that DID's record.
 */

import type { SeenWebvhVersion, WebvhVersionRecords } from '@kya-os/mcp';
import type { WebvhVersionSeen } from './durable-object.js';

/** Records in the objects of `namespace`, bound to the {@link WebvhVersionSeen} class: the object named for each DID. */
export function durableObjectWebvhVersionRecords(namespace: DurableObjectNamespace<WebvhVersionSeen>): WebvhVersionRecords {
  const objectOf = (did: string) => namespace.get(namespace.idFromName(did));
  return {
    read: async (did) => (await objectOf(did).read()) as SeenWebvhVersion | undefined,
    compareAndSet: (did, expected, next) => objectOf(did).compareAndSet(expected?.versionId ?? null, next),
  };
}
