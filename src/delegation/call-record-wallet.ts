/**
 * How a sender of call records (./call-record-sender.ts) reaches a wallet: the address the wallet's DID
 * document names, and one request to it. The document is that of a wallet a stranger may have named, so the
 * request follows no redirect, waits a limited time, and reads a limited answer. Nothing here rejects: what
 * a wallet did not answer in time or in form is an answer of its own.
 *
 * Internal; not exported from the package surface.
 */

import { logger } from '../logging/index.js';
import type { FetchProvider } from '../providers/base.js';
import { readCappedBody } from '../utils/bounded-read.js';
import { answerWithinDeadline } from '../utils/deadline.js';
import { BoundedCache } from '../utils/ttl-cache.js';
import { readCallRecordService } from './call-record-service.js';

/** The longest anything waits for a later try, in seconds, whatever a wallet says. */
export const MOST_WAIT_SECONDS = 3_600;
/** The most of a wallet's answer that is read, in bytes: a hundred results are a few thousand. */
const MOST_ANSWER_BYTES = 65_536;
/** How long a wallet's address is kept, in seconds. */
const ADDRESS_KEPT_SECONDS = 300;
/** The most addresses kept. */
const MOST_ADDRESSES = 10_000;

/** Where a wallet takes records: `undefined` where its document names no address, `unreadable` where it could not be read. */
export type WalletAddress = string | undefined | 'unreadable';

/** What a wallet says of one record. `seconds` is how long it asks to wait, and `fault` a word of its own. */
export type WalletResult =
  | { readonly status: 'kept' }
  | { readonly status: 'refused'; readonly fault: string | undefined }
  | { readonly status: 'later'; readonly seconds: number | undefined };

/** What a wallet makes of one request. */
export type WalletAnswer =
  /** A result for each record, in the request's order. */
  | { readonly kind: 'results'; readonly results: readonly WalletResult[] }
  /** The request is larger than it takes. */
  | { readonly kind: 'too_large' }
  /** It takes nothing now, and says for how long, or not. */
  | { readonly kind: 'not_now'; readonly seconds: number | undefined }
  /** Nothing a sender can use: no answer in time, one that cannot be read, or another status. */
  | { readonly kind: 'unusable' };

export interface CallRecordWallets {
  /** The address `wallet` takes records at. */
  addressOf(wallet: string): Promise<WalletAddress>;
  /** One request: the records in `jws`, to `address`. */
  send(address: string, jws: readonly string[]): Promise<WalletAnswer>;
}

export interface CallRecordWalletsOptions {
  readonly fetchProvider: FetchProvider;
  /** Take an address on a local host, over http too. */
  readonly development: boolean;
  /** How long a document and an answer are waited for, in milliseconds. */
  readonly timeoutMs: number;
  /** The time, in milliseconds since the epoch. */
  readonly now: () => number;
}

const UNUSABLE: WalletAnswer = { kind: 'unusable' };

/** What `Retry-After` says, in seconds from `now`: whole seconds or an HTTP date; `undefined` for neither. */
function retryAfterOf(header: string | null, now: number): number | undefined {
  if (header === null) return undefined;
  const seconds = /^\d+$/.test(header.trim()) ? Number(header) : (Date.parse(header) - now) / 1000;
  return Number.isFinite(seconds) ? Math.min(Math.max(Math.ceil(seconds), 1), MOST_WAIT_SECONDS) : undefined;
}

/** One of a wallet's results. A status that is not known, or a result that is missing, is `later`. */
function resultOf(value: unknown): WalletResult {
  const { status, fault, retryAfter } = (value ?? {}) as { status?: unknown; fault?: unknown; retryAfter?: unknown };
  if (status === 'kept') return { status };
  // A fault goes to the host's handler and log, so it is a word and never text of the wallet's own making.
  if (status === 'refused') return { status, fault: typeof fault === 'string' && /^[a-z_]{1,48}$/.test(fault) ? fault : undefined };
  const asked = status === 'later' && typeof retryAfter === 'number' && retryAfter > 0;
  return { status: 'later', seconds: asked ? Math.min(Math.ceil(retryAfter), MOST_WAIT_SECONDS) : undefined };
}

export function createCallRecordWallets({ fetchProvider, development, timeoutMs, now }: CallRecordWalletsOptions): CallRecordWallets {
  const kept = new BoundedCache<{ readonly address: string | undefined }>({ maxEntries: MOST_ADDRESSES, now });
  /** The reads under way, so that the requests of many servers share one. */
  const reading = new Map<string, Promise<WalletAddress>>();

  async function read(wallet: string): Promise<WalletAddress> {
    try {
      const document = await answerWithinDeadline('the wallet\'s DID document', () => fetchProvider.resolveDID(wallet), timeoutMs);
      if (document === null) return 'unreadable';
      const address = readCallRecordService(document, wallet, { development })?.records;
      kept.set(wallet, { address }, now() + ADDRESS_KEPT_SECONDS * 1000);
      return address;
    } catch {
      logger.warn('[kya-os] Could not read the wallet DID document.');
      return 'unreadable';
    }
  }

  return {
    async addressOf(wallet) {
      const known = kept.get(wallet);
      if (known !== undefined) return known.address;
      const underWay = reading.get(wallet);
      if (underWay !== undefined) return underWay;
      const address = read(wallet).finally(() => reading.delete(wallet));
      reading.set(wallet, address);
      return address;
    },

    async send(address, jws) {
      const signal = AbortSignal.timeout(timeoutMs);
      const ask = async (): Promise<WalletAnswer> => {
        const response = await fetchProvider.fetch(address, {
          method: 'POST',
          headers: { 'content-type': 'application/json', accept: 'application/json' },
          body: JSON.stringify({ records: jws }),
          redirect: 'manual',
          credentials: 'omit',
          referrerPolicy: 'no-referrer',
          signal,
        });
        if (response.status !== 200) {
          void response.body?.cancel().catch(() => undefined);
          if (response.status === 413) return { kind: 'too_large' };
          if (response.status === 429 || response.status === 503) return { kind: 'not_now', seconds: retryAfterOf(response.headers.get('retry-after'), now()) };
          return UNUSABLE;
        }
        const bytes = response.body === null
          ? new Uint8Array()
          : await readCappedBody(response.body, { maxBytes: MOST_ANSWER_BYTES, signal, tooLarge: () => new Error(`the answer is longer than ${MOST_ANSWER_BYTES} bytes`) });
        const body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as { results?: unknown } | null;
        const results = body?.results;
        return Array.isArray(results) ? { kind: 'results', results: jws.map((_, index) => resultOf(results[index])) } : UNUSABLE;
      };
      try {
        return await answerWithinDeadline('the wallet', ask, timeoutMs);
      } catch {
        logger.warn('[kya-os] Could not deliver a batch of call records.');
        return UNUSABLE;
      }
    },
  };
}
