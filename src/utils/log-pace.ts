/**
 * The pace of the operator's log on the verification path: what a presenter can make it say, said
 * at a pace no presenter sets. It is the one way a line a presenter can cause reaches the log, so
 * that no request, however forged, costs the log more than this pace lets it.
 *
 * Each line is paced by a key: a kind of line, and only what of it no presenter chose, such as a
 * trust domain its bundle source answered for, or a rule from a closed set. A value read from what
 * a presenter sent may stand in the line, sanitized, but never in its key, or a presenter could
 * make a key of every request. A key's line is told at once, and the key is then quiet for
 * {@link LOG_PACE_INTERVAL_MS}: the lines of it that come in that time are held back, and told as
 * one count when the minute ends. A key whose lines keep coming stays quiet, with one count a
 * minute; one with none in a minute is told of afresh.
 *
 * A count tells, as its detail, a sample of the lines it held back: at most {@link LOG_PACE_SAMPLE}
 * distinct lines, drawn at random among the distinct lines held back that minute, each cut to
 * {@link LOG_PACE_SAMPLE_LENGTH} characters. So what one presenter caused is not hidden from the
 * operator by another's line of the same kind told first, and a presenter cannot choose which of
 * its lines reach the log by the order or the number it sends them in.
 *
 * At most {@link LOG_PACE_LINES} lines are told a minute, counts included, whatever the keys: the
 * rest are held back, and told as one count when the minute ends. So a presenter that makes lines
 * of many keys, each told once, cannot fill the log either.
 *
 * The pace reads no clock. A minute is a timer's, unref'd so that a server can still end, and so a
 * clock that throws, gives no number, or steps back cannot touch it. At most {@link LOG_PACE_KEYS}
 * keys are kept quiet, the one told of longest ago forgotten first: one forgotten is told of afresh,
 * and the count it held is still told when its minute ends.
 */

import { logger } from '../logging/index.js';
import { BoundedCache } from './ttl-cache.js';

/** How many of the lines a count held back it tells, at most. */
export const LOG_PACE_SAMPLE = 3;

/** How many characters of a line held back a count tells, at most. */
export const LOG_PACE_SAMPLE_LENGTH = 512;

/** How long a key told of is quiet, and how long a minute of the log's lines is, in milliseconds. */
export const LOG_PACE_INTERVAL_MS = 60_000;

/** How many keys are kept quiet at once. */
export const LOG_PACE_KEYS = 1024;

/** The most lines told a minute, of every key. */
export const LOG_PACE_LINES = 100;

/** The level a line is told at. */
export type PacedLevel = 'debug' | 'warn' | 'error';

/** A line of the operator's log a presenter may cause, and what it is paced by. */
export interface PacedLine {
  /**
   * What the line is paced by: a kind of line, and only what of it no presenter chose. Never a
   * value read from what a presenter sent.
   */
  readonly key: string;
  /** What the line opens with, such as `[x509-svid]`, and the count of the lines held back too. */
  readonly tag: string;
  /** The line, each value in it sanitized. */
  readonly line: string;
  /** What a count of the lines held back counts, as `<tag> <n> more held back in the last minute: <counted>`. */
  readonly counted: string;
  /** The level the line and its count are told at. Default `warn`. */
  readonly level?: PacedLevel;
  /**
   * What is told with the line, such as `{ error }`. It is not kept for a line held back: a count
   * tells, as its detail, a sample of the lines it held back ({@link LOG_PACE_SAMPLE}).
   */
  readonly detail?: unknown;
}

/** Tell the operator `paced.line` at the pace of the path, or hold it back to be counted. Never throws but as the log does. */
export type TellPaced = (paced: PacedLine) => void;

/** A pace: how a line is told at it, and how it ends. */
export interface LogPace {
  readonly tell: TellPaced;
  /**
   * End the pace, for one that ends before its process does, as a test's: its timers are cleared,
   * what it held back is not told, and it tells nothing more.
   */
  readonly close: () => void;
}

/** The bounds of a pace: {@link LOG_PACE_KEYS} and {@link LOG_PACE_LINES} unless given. */
export interface LogPaceOptions {
  /** How many keys are kept quiet at once. */
  readonly keys?: number;
  /** The most lines told a minute. */
  readonly linesPerMinute?: number;
}

/** A whole number from 0 up to, not including, `bound`, drawn by WebCrypto so that no presenter can foresee it. */
function drawBelow(bound: number): number {
  return globalThis.crypto.getRandomValues(new Uint32Array(1))[0]! % bound;
}

/**
 * Lines held back: how many, and a sample of the distinct ones, drawn by reservoir sampling, so that
 * each distinct line not already in the sample stands the same chance of being in it.
 */
class HeldBack {
  count = 0;
  private sample: string[] = [];
  /** How many lines were offered to the sample that it did not already hold. */
  private offered = 0;

  /** Hold back `count` lines, of which `lines` are offered to the sample. */
  add(count: number, lines: readonly string[]): void {
    this.count += count;
    for (const line of lines) {
      const text = line.slice(0, LOG_PACE_SAMPLE_LENGTH);
      if (this.sample.includes(text)) continue;
      this.offered += 1;
      if (this.sample.length < LOG_PACE_SAMPLE) this.sample.push(text);
      else {
        const slot = drawBelow(this.offered);
        if (slot < LOG_PACE_SAMPLE) this.sample[slot] = text;
      }
    }
  }

  /** The count and the sample held back, and nothing held back from now on. */
  take(): { count: number; sample: string[] } {
    const taken = { count: this.count, sample: this.sample };
    this.count = 0;
    this.sample = [];
    this.offered = 0;
    return taken;
  }
}

/** A key told of in the last minute: what it held back since. */
interface Quiet {
  readonly heldBack: HeldBack;
  readonly tag: string;
  readonly counted: string;
  readonly level: PacedLevel;
}

/** A minute of the log's lines: how many were told, and what was held back past its bound. */
interface Minute {
  told: number;
  readonly heldBack: HeldBack;
}

/**
 * A pace of its own. The path tells its lines through the one pace {@link tellPaced}; a pace of its
 * own is for a test, or for a log the path does not share.
 *
 * @throws {RangeError} when `keys` or `linesPerMinute` is not a whole number of at least 1.
 */
export function createLogPace({ keys = LOG_PACE_KEYS, linesPerMinute = LOG_PACE_LINES }: LogPaceOptions = {}): LogPace {
  for (const [name, bound] of [['keys', keys], ['linesPerMinute', linesPerMinute]] as const) {
    if (!Number.isSafeInteger(bound) || bound < 1) throw new RangeError(`${name} must be a whole number of at least 1`);
  }
  const quiet = new BoundedCache<Quiet>({ maxEntries: keys });
  const timers = new Set<ReturnType<typeof setTimeout>>();
  let open: Minute | undefined;
  let closed = false;

  /** Run `then` a minute on, on a timer that holds no process open, and that nothing `then` throws ends the process from. */
  const later = (then: () => void): void => {
    const timer = setTimeout(() => {
      timers.delete(timer);
      try {
        then();
      } catch {
        // A log that throws loses this line: thrown out of a timer, it would end the process.
      }
    }, LOG_PACE_INTERVAL_MS);
    timers.add(timer);
    if (typeof timer === 'object' && typeof timer.unref === 'function') timer.unref();
  };

  /** The minute open, opened now when none is, and told of when it ends if it held lines back. */
  const minute = (): Minute => {
    if (open !== undefined) return open;
    const opened: Minute = { told: 0, heldBack: new HeldBack() };
    open = opened;
    later(() => {
      open = undefined;
      const { count, sample } = opened.heldBack.take();
      if (count > 0) {
        say('warn', `[kya-os] ${count} more held back in the last minute: lines of any kind past the ${linesPerMinute} a minute the log tells of what presenters cause`, sample);
      }
    });
    return opened;
  };

  /**
   * Whether the minute has room for one more line, counting it when it has; when not, holding back
   * the `count` lines it stands for, with `lines` of them offered to the minute's sample.
   */
  const room = (count: number, lines: readonly string[]): boolean => {
    const now = minute();
    if (now.told >= linesPerMinute) {
      now.heldBack.add(count, lines);
      return false;
    }
    now.told += 1;
    return true;
  };

  /** Keep `key` quiet for a minute; then tell what it held back, if anything, and keep it quiet again, or end its quiet. */
  const keepQuiet = (key: string, state: Quiet): void => {
    later(() => {
      const { count, sample } = state.heldBack.take();
      if (count === 0) {
        if (quiet.peek(key) === state) quiet.delete(key);
        return;
      }
      keepQuiet(key, state);
      if (room(count, sample)) say(state.level, `${state.tag} ${count} more held back in the last minute: ${state.counted}`, sample);
    });
  };

  const tell: TellPaced = ({ key, tag, line, counted, level = 'warn', detail }) => {
    if (closed) return;
    const held = quiet.peek(key);
    if (held !== undefined) {
      held.heldBack.add(1, [line]);
      return;
    }
    if (!room(1, [line])) return;
    const state: Quiet = { heldBack: new HeldBack(), tag, counted, level };
    quiet.set(key, state, Number.POSITIVE_INFINITY);
    keepQuiet(key, state);
    say(level, line, detail);
  };

  const close = (): void => {
    closed = true;
    for (const timer of timers) clearTimeout(timer);
    timers.clear();
    quiet.clear();
    open = undefined;
  };

  return { tell, close };
}

/** The one pace of the verification path's log. */
export const tellPaced: TellPaced = createLogPace().tell;

/** Tell `line` at `level`, with `detail` when there is one. */
function say(level: PacedLevel, line: string, detail?: unknown): void {
  if (detail === undefined) logger[level](line);
  else logger[level](line, detail);
}
