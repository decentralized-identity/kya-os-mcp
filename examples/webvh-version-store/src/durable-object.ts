/**
 * The did:webvh versions a deployment on Cloudflare Workers has seen, in Durable Objects: one object
 * for each DID, named for it, which keeps that DID's record in its storage. The Worker exports this
 * class and binds it, as `WEBVH_VERSIONS_SEEN` in this example.
 */

import { DurableObject } from 'cloudflare:workers';
import type { SeenWebvhVersion } from '@kya-os/mcp';

/**
 * The record of the DID this object is named for. A Durable Object delivers no other call while one
 * waits on its storage, so `compareAndSet`'s read and write, with nothing else awaited between them,
 * are one step. When the record kept is the version to keep already, `compareAndSet` has compared it
 * here, in the one object that writes it, and writes nothing, so a log that has not changed since a
 * verifier last saw it, as most have not, costs the object a read and no write.
 */
export class WebvhVersionSeen extends DurableObject {
  async read(): Promise<SeenWebvhVersion | undefined> {
    return this.ctx.storage.get<SeenWebvhVersion>('seen');
  }

  async compareAndSet(expectedVersionId: string | null, next: SeenWebvhVersion): Promise<boolean> {
    const kept = await this.ctx.storage.get<SeenWebvhVersion>('seen');
    if ((kept?.versionId ?? null) !== expectedVersionId) return false;
    const unchanged = kept !== undefined && kept.number === next.number && kept.versionId === next.versionId && kept.deactivated === next.deactivated;
    if (!unchanged) await this.ctx.storage.put('seen', next);
    return true;
  }
}
