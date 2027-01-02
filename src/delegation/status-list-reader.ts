/**
 * A status list resolver that reads the lists itself: through a fetch provider, under the rules every
 * status list is read by (`./status-list-fetch.ts`), each list's proof checked with a DID resolver and
 * the list held to the one who keeps it (`../card/revocation.ts`). It keeps the lists it read for as
 * long as it is told, and never an answer about an entry.
 */

import { buildRevocationChecker } from '../card/revocation.js';
import { createStatusListProofVerifier } from '../card/status-list-proof.js';
import { isDid } from '../utils/did-syntax.js';
import type { PrivateNetworkTransport } from '../utils/private-network-rule.js';
import { RefusalError } from '../utils/refusal.js';
import { UndecidedRefusalError } from '../utils/thrown-words.js';
import { assertStatusListIssuers, type StatusListIssuers } from '../utils/statuslist-keeper.js';
import type { SafeFetch } from '../utils/safe-fetch-types.js';
import { DidDocumentCache, type LoadedDidDocument } from './did-document-cache.js';
import { fetchStatusListJson } from './status-list-fetch.js';
import type { WebvhVersionStore } from './did-webvh-seen.js';
import type { DIDResolver, StatusListResolver } from './vc-verifier.types.js';

/** What {@link createStatusListReaders} reads with. */
export interface StatusListReaderDeps {
  readonly fetchProvider: PrivateNetworkTransport;
  /** Resolves the DID of a list's signer. */
  readonly didResolver: DIDResolver;
  readonly dependencyTimeoutMs: number;
  /** How long a list is kept, in milliseconds; 0 keeps none, and calls at one moment still share a read. */
  readonly cacheTtlMs: number;
  readonly development: boolean;
  /** A diagnostic run handles expected refusals in its own report. */
  readonly reportFailures?: boolean;
  /** Where the newest time of each list read is kept: the store the verifier keeps its did:webvh versions in, so that a restart does not forget them. */
  readonly versionsSeen?: WebvhVersionStore;
}

// Read once, before asynchronous work. Callers can replace a policy without changing in-flight checks.
function signerPolicy(issuers?: StatusListIssuers): StatusListIssuers | undefined {
  if (issuers === undefined) return;
  assertStatusListIssuers(issuers);
  return Object.fromEntries(Object.entries(issuers).map(([did, urls]) => {
    if (!isDid(did)) throw new TypeError('statusListIssuers keys must be issuer DIDs');
    return [did, [...urls]];
  }));
}

type StatusListReaders = (issuers?: StatusListIssuers) => StatusListResolver;

/** Readers share documents and rollback protection. Each holds its own signer assignments. */
export function createStatusListReaders(deps: StatusListReaderDeps): StatusListReaders {
  const { fetchProvider, didResolver, dependencyTimeoutMs, cacheTtlMs, development, versionsSeen } = deps;
  const lists = new DidDocumentCache<{ readonly json: unknown }>(dependencyTimeoutMs);

  const load = async (url: string): Promise<LoadedDidDocument<{ readonly json: unknown }>> => {
    const json = await fetchStatusListJson(fetchProvider, url, { timeoutMs: dependencyTimeoutMs, development });
    return { document: { json }, bytes: JSON.stringify(json).length };
  };
  // Signer policy never makes a credential-supplied URL safe to fetch.
  const fetch: SafeFetch = async (url) => {
    const list = await lists.resolve(url, cacheTtlMs, () => load(url));
    return { ok: list !== null, status: list === null ? 404 : 200, json: async () => list?.json };
  };

  const check = buildRevocationChecker({
    fetch,
    verifyStatusList: createStatusListProofVerifier({ didResolver, dependencyTimeoutMs }),
    dependencyTimeoutMs,
    ...(versionsSeen === undefined ? {} : { versionsSeen }),
  }, deps.reportFailures ?? true);
  return assignments => {
    const issuers = signerPolicy(assignments);
    return {
      async checkStatus(status, context) {
        const answer = await check(status as Parameters<typeof check>[0], context, issuers);
        // The checker answers `revoked` for a status it could not prove clear too, and says so by its code.
        if (answer.revoked === true && answer.code !== undefined && answer.code !== 'delegation_revoked') {
          throw new (answer.unchecked ? UndecidedRefusalError : RefusalError)(answer.code, answer.reason ?? 'the status list could not be read or checked');
        }
        return answer.revoked;
      },
    };
  };
}
