/**
 * A status list resolver that reads the lists itself: through a fetch provider, under the rules every
 * status list is read by (`./status-list-fetch.ts`), each list's proof checked with a DID resolver and
 * the list held to the one who keeps it (`../card/revocation.ts`). It keeps the lists it read for as
 * long as it is told, and never an answer about an entry.
 */

import { createRevocationChecker } from '../card/revocation.js';
import { createStatusListProofVerifier } from '../card/status-list-proof.js';
import type { PrivateNetworkTransport } from '../utils/private-network-rule.js';
import { RefusalError } from '../utils/refusal.js';
import type { SafeFetch } from '../utils/safe-fetch-types.js';
import { DidDocumentCache, type LoadedDidDocument } from './did-document-cache.js';
import { fetchStatusListJson } from './status-list-fetch.js';
import type { DIDResolver, StatusListResolver } from './vc-verifier.types.js';

/** What {@link createStatusListReader} reads with. */
export interface StatusListReaderDeps {
  readonly fetchProvider: PrivateNetworkTransport;
  /** Resolves the DID of a list's signer. */
  readonly didResolver: DIDResolver;
  readonly dependencyTimeoutMs: number;
  /** How long a list is kept, in milliseconds; 0 keeps none, and calls at one moment still share a read. */
  readonly cacheTtlMs: number;
  readonly development: boolean;
}

/** Build the resolver. An entry whose status cannot be read is thrown as the `RefusalError` of why, and is never clear. */
export function createStatusListReader(deps: StatusListReaderDeps): StatusListResolver {
  const { fetchProvider, didResolver, dependencyTimeoutMs, cacheTtlMs, development } = deps;
  const lists = new DidDocumentCache<{ readonly json: unknown }>(dependencyTimeoutMs);

  const load = async (url: string, operatorNamed?: (url: string) => boolean): Promise<LoadedDidDocument<{ readonly json: unknown }>> => {
    const json = await fetchStatusListJson(fetchProvider, url, {
      timeoutMs: dependencyTimeoutMs,
      development,
      ...(operatorNamed === undefined ? {} : { operatorNamed }),
    });
    return { document: { json }, bytes: JSON.stringify(json).length };
  };
  // A list the operator named may be read on a private host, so it is kept apart from one that may not.
  const fetch: SafeFetch = async (url, init) => {
    const operatorNamed = init?.operatorNamed;
    const key = `${operatorNamed === undefined ? 'any' : 'named'} ${url}`;
    const list = await lists.resolve(key, cacheTtlMs, () => load(url, operatorNamed));
    return { ok: list !== null, status: list === null ? 404 : 200, json: async () => list?.json };
  };

  const check = createRevocationChecker({
    fetch,
    verifyStatusList: createStatusListProofVerifier({ didResolver, dependencyTimeoutMs }),
    dependencyTimeoutMs,
  });
  return {
    async checkStatus(status, context) {
      const answer = await check(status as Parameters<typeof check>[0], context);
      // The checker answers `revoked` for a status it could not prove clear too, and says so by its code.
      if (answer.revoked === true && answer.code !== undefined && answer.code !== 'delegation_revoked') {
        throw new RefusalError(answer.code, answer.reason ?? 'the status list could not be read or checked');
      }
      return answer.revoked;
    },
  };
}
