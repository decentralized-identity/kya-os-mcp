/**
 * What the Workload API client tells, in one set of words for a line and a failure alike: what a
 * call that waits has seen, and the one line of a connection, which names the calls it holds up by
 * the connection's own methods, as an adopter wrote them, so that a reader can find the line's
 * cause in their code. Every value from outside the process is cleaned before it is in a line.
 */
import { logger } from '../../logging/index.js';
import { sanitizeForMessage } from '../../utils/message-text.js';
import { INTERNAL, NOT_FOUND, PERMISSION_DENIED, statusName, UNAVAILABLE, UNIMPLEMENTED, WorkloadApiError, type CallFailure } from './workload-api-wire.js';

/** The tag the operator's log names the client by, as `workloadApiBundles` names it. */
const LOG_TAG = '[workload-api]';
/** The most values a line names of a list, the rest counted. */
const MOST_NAMED = 8;

/** A value from outside the process, fit for a line. */
export const clean = (value: string): string => sanitizeForMessage(value, 255);

/** Words, as a sentence lists them: "a", "a and b", "a, b and c", at most eight named and the rest counted. */
export function joined(words: readonly string[]): string {
  const named = words.slice(0, MOST_NAMED);
  if (words.length > MOST_NAMED) return `${named.join(', ')} and ${words.length - MOST_NAMED} more`;
  return named.length <= 1 ? named.join('') : `${named.slice(0, -1).join(', ')} and ${named.at(-1)!}`;
}

/** Values from outside the process, cleaned, as a sentence lists them. */
export const listed = (values: readonly string[]): string => joined(values.map(clean));

/** What a call that waits last saw, in the words its line and its failure share, with gRPC's code for it. */
export interface Sight {
  code: number;
  words: string;
}

/** What a call that waited saw where it saw nothing: no answer, and nothing that ended the call. */
export const SILENT: Sight = { code: UNAVAILABLE, words: 'the agent has not answered' };

/** gRPC's status, and what the agent said with it, cleaned. */
const statusWords = (code: number, said: string): string => (said === '' ? `(${statusName(code)})` : `(${statusName(code)}, "${clean(said)}")`);

/** The SPIFFE IDs of identities, as what the process holds or is issued: "the identity of a", "the identities of a and b". */
export const identitiesOf = (ids: readonly string[]): string => (ids.length === 1 ? `the identity of ${listed(ids)}` : `the identities of ${listed(ids)}`);

/** What an answer without the identity asked for gave, by the SPIFFE IDs it held. */
export function unservedSight(held: readonly string[]): Sight {
  const unique = [...new Set(held)];
  if (unique.length === 0) return { code: NOT_FOUND, words: 'the agent answered with no identity' };
  return { code: NOT_FOUND, words: `only ${identitiesOf(unique)} ${unique.length === 1 ? 'is' : 'are'} issued` };
}

/**
 * What a call that saw `failure` waits on, or null where the failure ends the call at once.
 * `refused` words a PERMISSION_DENIED from what the agent said with it, by default as no identity issued yet.
 */
export function sightOf(failure: CallFailure, refused: (said: string) => string = refusedWords): Sight | null {
  switch (failure.kind) {
    case 'unreached':
      return { code: UNAVAILABLE, words: `the agent cannot be reached (${clean(failure.cause)})` };
    case 'cut':
      return { code: UNAVAILABLE, words: failure.cause === undefined ? 'the call was cut off' : `the call was cut off (${clean(failure.cause)})` };
    case 'http':
      return { code: UNAVAILABLE, words: `the agent answered HTTP status ${clean(failure.status)}` };
    case 'ended':
      return { code: UNAVAILABLE, words: 'the agent ended the stream' };
    case 'status':
      if (failure.code === PERMISSION_DENIED) return { code: PERMISSION_DENIED, words: refused(failure.said) };
      if (failure.code === UNAVAILABLE) return { code: UNAVAILABLE, words: `the agent is unavailable ${statusWords(UNAVAILABLE, failure.said)}` };
      return null;
    case 'unread':
      return null;
  }
}

/** PERMISSION_DENIED, as SPIRE refuses a process it has issued no identity to, or not yet. */
export const refusedWords = (said: string): string => `no identity is issued yet ${statusWords(PERMISSION_DENIED, said)}`;

/**
 * PERMISSION_DENIED for a JWT-SVID asked for by name, which may be refused while others are issued,
 * and so never reads as no identity issued: with the identities `holds`, which a held stream already
 * shows the process holds, where one is held. Nothing is opened to find out.
 */
export function refusedByName(spiffeId: string, holds: readonly string[], said: string): string {
  const held = holds.length === 0 ? '' : `, which holds ${identitiesOf(holds)}`;
  return `no JWT-SVID of ${clean(spiffeId)} is issued to this process ${statusWords(PERMISSION_DENIED, said)}${held}`;
}

/** The error a call fails with at once, for a failure {@link sightOf} gives no sight of. */
export function failedAtOnce(failure: CallFailure, where: string, call: string): WorkloadApiError {
  if (failure.kind === 'status' && failure.code === UNIMPLEMENTED) {
    return new WorkloadApiError(UNIMPLEMENTED, `the Workload API at ${where}: the agent does not serve ${call} ${statusWords(UNIMPLEMENTED, failure.said)}`);
  }
  if (failure.kind === 'status') return new WorkloadApiError(failure.code, `the Workload API at ${where}: the agent refused ${call} ${statusWords(failure.code, failure.said)}`);
  const cause = failure.kind === 'unread' ? failure.cause : failure.kind;
  return new WorkloadApiError(INTERNAL, `the Workload API at ${where}: the agent answered ${call} with ${cause}`);
}

/** What a call that waits stands for in the connection's line: its name there, and what it last saw. */
export interface Waiter {
  readonly call: string;
  sight: Sight | null;
}

/** The connection's line, kept by the calls that wait: told of each, of what each sees, and of what gets through. */
export interface Notices {
  /** A call waits, or what it saw changed. */
  seen(waiter: Waiter): void;
  /** A call waits no more: answered, failed, or cancelled. */
  gone(waiter: Waiter): void;
  /** Something got through. */
  answered(): void;
  close(): void;
}

/**
 * The one line of the connection at `where`, said once for each turn of the event loop in which what
 * it holds up gains a call or a sight, and naming each call it then holds up; nothing is said when
 * one is only let go. Once a line is said, a turn in which something gets through and nothing is
 * held up says that the connection answers again.
 */
export function connectionNotices(where: string): Notices {
  const waiting: Waiter[] = [];
  let told = new Set<string>();
  let holding = false;
  let answeredThisTurn = false;
  let soon = false;
  let closed = false;
  const say = (): void => {
    soon = false;
    if (closed) return;
    const groups = new Map<string, string[]>();
    const now = new Set<string>();
    for (const { call, sight } of waiting) {
      if (sight === null) continue;
      now.add(`${sight.words}\u0000${call}`);
      const calls = groups.get(sight.words) ?? [];
      if (!calls.includes(call)) calls.push(call);
      groups.set(sight.words, calls);
    }
    const gained = [...now].some((pair) => !told.has(pair));
    told = now;
    if (gained) {
      const held = [...groups].map(([words, calls]) => `${joined(calls)}: ${words}`).join('; ');
      logger.warn(`${LOG_TAG} the Workload API at ${where} holds up ${held}`);
      holding = true;
    } else if (now.size === 0 && holding && answeredThisTurn) {
      logger.warn(`${LOG_TAG} the Workload API at ${where} answers again`);
      holding = false;
    }
    answeredThisTurn = false;
  };
  const later = (): void => {
    if (soon || closed) return;
    soon = true;
    setImmediate(say);
  };
  return {
    seen: (waiter) => {
      if (!waiting.includes(waiter)) waiting.push(waiter);
      later();
    },
    gone: (waiter) => {
      const at = waiting.indexOf(waiter);
      if (at >= 0) waiting.splice(at, 1);
      later();
    },
    answered: () => {
      answeredThisTurn = true;
      later();
    },
    close: () => {
      closed = true;
      waiting.length = 0;
    },
  };
}
