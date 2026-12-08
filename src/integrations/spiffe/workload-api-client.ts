/**
 * A client of the SPIFFE Workload API over Node's own HTTP/2, for `@kya-os/mcp/spiffe/workload-api`:
 * the library's {@link WorkloadApiClient} seam, filled with no dependency. It speaks the subset of
 * gRPC the Workload API uses, in `workload-api-wire.ts`, and the messages of `workloadapi.proto` it
 * reads or writes, by hand, in `workload-api-proto.ts`. An adopter who never imports this entry loads
 * none of it, and installs nothing for it.
 *
 * Nothing is opened until the first call, and then one connection serves every call. Each streaming
 * RPC is opened at its first call and held open for as long as the connection lives, as the Workload
 * API asks (§4.2): a call answers the stream's latest message. A held stream keeps the process
 * running until `close()`, as any open socket does, so a script that asks once and is then done calls
 * `close()`; a connection whose agent is down holds nothing once its calls have failed. How a call
 * waits, and for how long, is in `workload-api-wait.ts`: every call is answered, or waits to
 * `answerWithinMs` through an agent that cannot be reached, through PERMISSION_DENIED and through an
 * answer without what it asked for, and then fails saying what it last saw. While a call waits, the
 * operator's log says what holds it up, in one line for the connection, through the library's logger
 * at warn, tagged `[workload-api]`: at once for what the call has seen, and, for a call that has seen
 * nothing, no answer and no refusal, after `SILENT_AFTER_MS`, a second, as one the agent has not
 * answered. So too a call whose try reached the agent and then saw nothing for as long, whatever the
 * call saw before: an agent that comes up and holds a call is not left named as one out of reach.
 *
 * A WIT-SVID is asked for with no SPIFFE ID, on one stream, and each answer is picked down to the
 * SPIFFE IDs asked for so far: of any other, its SPIFFE ID alone is read, and its token and key are
 * never made into strings. The stream's bytes are zeroed once read. A JWT-SVID is asked for as the
 * caller writes the request: named, by name; with no SPIFFE ID, the agent mints one for every
 * identity the process has, each a bearer token, and answers them all.
 *
 * A call fails with a {@link WorkloadApiError}, whose `code` is gRPC's status for what it last saw:
 * 14, UNAVAILABLE, where the agent could not be reached or did not answer; 7, PERMISSION_DENIED, where
 * it issued no identity; 5, NOT_FOUND, where it answered without what was asked; 1, CANCELLED, where
 * the connection was closed; and the agent's own code where it failed the call with another, 12,
 * UNIMPLEMENTED, among them, as SPIRE answers a WIT where it serves none.
 */
import { connect as connectHttp2, type ClientHttp2Session, type ClientHttp2Stream } from 'node:http2';
import { connect as connectNet } from 'node:net';
import { sanitizeForMessage } from '../../utils/message-text.js';
import type {
  WorkloadApiClient,
  WorkloadApiJwtSvidRequest,
  WorkloadApiJwtSvidResponse,
  WorkloadApiWitSvidRequest,
  WorkloadApiWitSvidResponse,
  WorkloadApiX509SvidResponse,
} from './workload-api.js';
import { clean, connectionNotices, listed, refusedByName, refusedWords, SILENT, unservedSight } from './workload-api-notices.js';
import {
  decodeJwtBundlesResponse,
  decodeJwtSvidResponse,
  decodeWitBundlesResponse,
  decodeX509BundlesResponse,
  decodeX509SvidResponse,
  EMPTY,
  encodeFields,
  EVERY_ID,
  pickWitSvids,
  type WitPick,
} from './workload-api-proto.js';
import { DEFAULT_ANSWER_WITHIN_MS } from './workload-api-timing.js';
import { connectionBackoff, heldStream, unaryCall, type Held, type Shared } from './workload-api-wait.js';
import { CANCELLED, frameOf, targetOf, WorkloadApiError } from './workload-api-wire.js';

export { DEFAULT_ANSWER_WITHIN_MS } from './workload-api-timing.js';
export { WorkloadApiError } from './workload-api-wire.js';

/** The longest a Node timer waits: a call's deadline is set by one. */
const LONGEST_TIMER_MS = 2_147_483_647;

/** Where the Workload API is, and how long a call waits for it. */
export interface WorkloadApiConnectOptions {
  /** The endpoint, as `SPIFFE_ENDPOINT_SOCKET` writes it: `unix:///path`, `unix:/path` or `tcp://ip:port`. Default: `SPIFFE_ENDPOINT_SOCKET`. */
  address?: string;
  /** How long a call waits to be answered, whatever it waits for, in milliseconds. Default: {@link DEFAULT_ANSWER_WITHIN_MS}. */
  answerWithinMs?: number;
}

/** The library's seam, every RPC filled, and the way to let go of the streams. */
export interface WorkloadApiConnection extends Required<WorkloadApiClient> {
  /**
   * Close the connection: each call waiting fails with CANCELLED, and so does each call made after.
   * Until it is closed, a stream it holds keeps the process running.
   */
  close(): void;
}

/**
 * Connect to the Workload API at `options.address`. Nothing is opened until the first call.
 *
 * @throws {TypeError} when there is no address, the address is not one `SPIFFE_ENDPOINT_SOCKET` may
 *   hold, or `answerWithinMs` is not a number of milliseconds a Node timer waits.
 */
export function connectWorkloadApi(options: WorkloadApiConnectOptions = {}): WorkloadApiConnection {
  const address = options.address ?? process.env.SPIFFE_ENDPOINT_SOCKET;
  if (address === undefined) throw new TypeError('connectWorkloadApi: no address, and SPIFFE_ENDPOINT_SOCKET is not set');
  const target = targetOf(address);
  const withinMs = options.answerWithinMs ?? DEFAULT_ANSWER_WITHIN_MS;
  if (typeof withinMs !== 'number' || !Number.isFinite(withinMs) || withinMs <= 0 || withinMs > LONGEST_TIMER_MS) {
    throw new TypeError(`connectWorkloadApi: answerWithinMs is a number of milliseconds above 0 and at most ${LONGEST_TIMER_MS}: got ${sanitizeForMessage(withinMs)}`);
  }
  const where = clean(address);
  const shared: Shared = { where, withinMs, backoff: connectionBackoff(), notices: connectionNotices(where), cancels: new Set() };
  const streams = new Map<string, Held<unknown>>();
  let session: ClientHttp2Session | null = null;
  let closed = false;

  const sessionNow = (): ClientHttp2Session => {
    if (session !== null && !session.closed && !session.destroyed) return session;
    const opened = connectHttp2('http://localhost', {
      createConnection: () => ('path' in target ? connectNet(target.path) : connectNet(target.port, target.host)),
    });
    // A session that fails ends each of its streams, and each stream reads why for itself.
    opened.on('error', () => undefined);
    opened.on('close', () => {
      if (session === opened) session = null;
    });
    session = opened;
    return opened;
  };
  /** The way to ask `method` with `message`: each time, a stream of the one session. */
  const asking =
    (method: string, message: Uint8Array) =>
    (): ClientHttp2Stream => {
      const stream = sessionNow().request({
        ':method': 'POST',
        ':path': `/SpiffeWorkloadAPI/${method}`,
        'content-type': 'application/grpc',
        te: 'trailers',
        'workload.spiffe.io': 'true',
      });
      stream.end(frameOf(message));
      return stream;
    };
  const closedFor = (call: string): Promise<never> =>
    Promise.reject(new WorkloadApiError(CANCELLED, `the Workload API at ${where}: the connection is closed, and ${call} was not asked`));
  /** The stream of `method`, asked with an empty request, opened at its first call. */
  const held = <T>(method: string, decode: (bytes: Uint8Array) => T, wipe = false): Held<T> => {
    let stream = streams.get(method) as Held<T> | undefined;
    if (stream === undefined) {
      stream = heldStream(shared, asking(method, EMPTY), decode, wipe);
      streams.set(method, stream as Held<unknown>);
    }
    return stream;
  };
  const latestOf =
    <T>(method: string, call: string, decode: (bytes: Uint8Array) => T) =>
    (): Promise<T> =>
      closed ? closedFor(call) : held(method, decode).next({ call, serves: () => true, unserved: () => SILENT });
  /** The SPIFFE IDs of the identities a held stream shows the process holds. */
  const holds = (): string[] => {
    const x509 = (streams.get('FetchX509SVID') as Held<WorkloadApiX509SvidResponse> | undefined)?.latest();
    const wit = (streams.get('FetchWITSVID') as Held<WitPick> | undefined)?.latest();
    return [...new Set([...(x509?.svids ?? []).map((svid) => svid.spiffeId), ...(wit?.held ?? [])])];
  };

  // The SPIFFE IDs whose WIT-SVIDs have been asked for, EVERY_ID among them once one is asked for with none.
  const witAsked = new Set<string>();
  const fetchWitSvid = (wanted: WorkloadApiWitSvidRequest = {}): Promise<WorkloadApiWitSvidResponse> => {
    const id = wanted?.spiffeId ?? EVERY_ID;
    if (typeof id !== 'string') return Promise.reject(new TypeError('fetchWitSvid: spiffeId is a string'));
    const call = id === EVERY_ID ? 'fetchWitSvid' : `fetchWitSvid of ${clean(id)}`;
    if (closed) return closedFor(call);
    const stream = held('FetchWITSVID', (bytes) => pickWitSvids(bytes, witAsked), true);
    if (!witAsked.has(id)) {
      witAsked.add(id);
      // The answer held now named it and kept nothing of it, as nothing had asked for it: an answer that keeps it is asked for.
      const now = stream.latest();
      if (now !== null && (id === EVERY_ID ? now.svids.length < now.held.length : now.held.includes(id))) stream.reopen();
    }
    return stream
      .next({
        call,
        serves: (pick) => (id === EVERY_ID ? pick.svids.length > 0 : pick.svids.some((svid) => svid.spiffeId === id)),
        unserved: (pick) => unservedSight(pick.held),
      })
      .then((pick) => ({ svids: id === EVERY_ID ? pick.svids : pick.svids.filter((svid) => svid.spiffeId === id) }));
  };

  const fetchJwtSvid = (wanted: WorkloadApiJwtSvidRequest): Promise<WorkloadApiJwtSvidResponse> => {
    if (!Array.isArray(wanted?.audience) || !wanted.audience.every((one) => typeof one === 'string')) {
      return Promise.reject(new TypeError('fetchJwtSvid: audience is a list of strings'));
    }
    const { audience, spiffeId } = wanted;
    if (spiffeId !== undefined && typeof spiffeId !== 'string') return Promise.reject(new TypeError('fetchJwtSvid: spiffeId is a string'));
    const named = spiffeId !== undefined && spiffeId !== '';
    const call = `fetchJwtSvid${named ? ` of ${clean(spiffeId)}` : ''} for ${listed(audience)}`;
    if (closed) return closedFor(call);
    const message = encodeFields([...audience.map((one): [number, string] => [1, one]), [2, spiffeId]]);
    return unaryCall(shared, asking('FetchJWTSVID', message), decodeJwtSvidResponse, {
      call,
      serves: ({ svids }) => (named ? svids.some((svid) => svid.spiffeId === spiffeId) : svids.length > 0),
      unserved: ({ svids }) => unservedSight(svids.map((svid) => svid.spiffeId)),
      refused: (said) => (named ? refusedByName(spiffeId, holds(), said) : refusedWords(said)),
    });
  };

  return {
    fetchX509Svid: latestOf('FetchX509SVID', 'fetchX509Svid', decodeX509SvidResponse),
    fetchX509Bundles: latestOf('FetchX509Bundles', 'fetchX509Bundles', decodeX509BundlesResponse),
    fetchJwtBundles: latestOf('FetchJWTBundles', 'fetchJwtBundles', decodeJwtBundlesResponse),
    fetchWitBundles: latestOf('FetchWITBundles', 'fetchWitBundles', decodeWitBundlesResponse),
    fetchWitSvid,
    fetchJwtSvid,
    close: () => {
      if (closed) return;
      closed = true;
      for (const cancel of [...shared.cancels]) cancel();
      for (const stream of streams.values()) stream.close();
      streams.clear();
      shared.backoff.close();
      shared.notices.close();
      session?.close();
      session = null;
    },
  };
}
