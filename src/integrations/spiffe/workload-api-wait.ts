/**
 * How a Workload API call waits, by one rule for every call, a held stream's and the unary
 * FetchJWTSVID's alike: it is answered, or it waits to its deadline through an agent that cannot be
 * reached, through PERMISSION_DENIED, and through an answer without what it asked for, and then
 * fails saying what it last saw. SPIRE refuses an entry not yet synced as it refuses one that is
 * missing, so a call that failed at the refusal would leave its caller to write a retry of its own.
 * Any other status fails a call at once.
 *
 * Whatever does not get through tries again at the connection's one backoff's next round: a stream,
 * whatever ended it, and a unary call that could not reach the agent, was cut off, or was answered
 * UNAVAILABLE or an HTTP status. Anything that gets through sets that backoff back to its first step
 * and wakes everything waiting on it at once; a refusal wakes nothing. A held stream refused with
 * PERMISSION_DENIED waits on it too: its refusal says the process holds no identity yet, which an
 * answer to anything else the process asks may show has changed. The unary call asks for the
 * identity it names, so a refusal of it, PERMISSION_DENIED or an answer without what it asked for,
 * says nothing of any other call: it waits on a backoff of the call's own, of the same steps, which
 * no other call's answer wakes or sets back, and which moves the connection's not at all. A unary
 * call is sent at once, while the connection is down too, and a call that waits makes a last try
 * {@link LAST_TRY_BEFORE_MS} before its deadline, where the round falls after it. Nothing watches the
 * agent's socket: a call that has
 * seen nothing, no answer and no refusal, for {@link SILENT_AFTER_MS} is named in the connection's
 * line as one the agent has not answered, and so is a call whose try reached the agent and then saw
 * nothing for as long, whatever the call saw before it.
 *
 * Each timer is read from the global `setTimeout` as it is set, so a test that fakes the clock moves
 * every wait of the client.
 */
import { constants, type ClientHttp2Stream } from 'node:http2';
import { failedAtOnce, sightOf, SILENT, type Notices, type Sight, type Waiter } from './workload-api-notices.js';
import { backoffMs, LAST_TRY_BEFORE_MS, SILENT_AFTER_MS } from './workload-api-timing.js';
import { callOnce, CANCELLED, PERMISSION_DENIED, readCall, UNIMPLEMENTED, WorkloadApiError, type CallFailure, type Try } from './workload-api-wire.js';

/** What every call of a connection shares. */
export interface Shared {
  /** The connection's address, cleaned, as its lines and failures name it. */
  readonly where: string;
  /** How long a call waits to be answered. */
  readonly withinMs: number;
  readonly backoff: Backoff;
  readonly notices: Notices;
  /** The way to cancel each call that waits, for when the connection is closed. */
  readonly cancels: Set<() => void>;
}

/**
 * A backoff: what did not get through waits for its next round, or for anything to get through. The
 * connection has one, which its streams and its calls share; a unary call has one of its own for the
 * answers that refuse it.
 */
export interface Backoff {
  /** Something did not get through: the next round is set a step from now, where none is set yet. */
  failed(): void;
  /** Something got through: the backoff is at its first step again, and everything waiting on it is woken now. */
  through(): void;
  /** Wake `wake` at the next round, or when anything gets through. Returns the way to stop waiting. */
  wait(wake: () => void): () => void;
  close(): void;
}

/** A backoff at its first step, with nothing waiting on it: the connection's one, or a unary call's own. */
export function connectionBackoff(): Backoff {
  // The rounds in a row that nothing got through.
  let round = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;
  const waiting = new Set<() => void>();
  const wakeAll = (): void => {
    timer = null;
    const woken = [...waiting];
    waiting.clear();
    for (const wake of woken) wake();
  };
  return {
    failed: () => {
      if (timer !== null) return;
      timer = setTimeout(wakeAll, backoffMs(round));
      // A stream that is down, with no call waiting on it, holds no process open.
      timer.unref();
      round += 1;
    },
    through: () => {
      round = 0;
      if (timer !== null) clearTimeout(timer);
      wakeAll();
    },
    wait: (wake) => {
      waiting.add(wake);
      return () => void waiting.delete(wake);
    },
    close: () => {
      if (timer !== null) clearTimeout(timer);
      timer = null;
      waiting.clear();
    },
  };
}

/** A call that waits, settled once, whichever way. */
interface Waiting<T> {
  readonly promise: Promise<T>;
  done(): boolean;
  /** What the call saw, which its line and its failure at the deadline then say. */
  see(sight: Sight): void;
  resolve(value: T): void;
  reject(error: WorkloadApiError): void;
}

/**
 * A call, named `call` in its line and its failure, that fails at the connection's deadline with
 * what it last saw, runs `lastTry` {@link LAST_TRY_BEFORE_MS} before it, and is cancelled when the
 * connection is closed. Where it has seen nothing {@link SILENT_AFTER_MS} after it was made, it has
 * seen an agent that has not answered. `ended` runs once, as it stops waiting.
 */
function waitingCall<T>(shared: Shared, call: string, lastTry: () => void, ended: () => void): Waiting<T> {
  const waiter: Waiter = { call, sight: null };
  let settle: { resolve: (value: T) => void; reject: (error: Error) => void } | undefined;
  const promise = new Promise<T>((resolve, reject) => {
    settle = { resolve, reject };
  });
  let done = false;
  const timers: Array<ReturnType<typeof setTimeout>> = [];
  const finish = (): boolean => {
    if (done) return false;
    done = true;
    for (const timer of timers) clearTimeout(timer);
    shared.cancels.delete(cancel);
    shared.notices.gone(waiter);
    ended();
    return true;
  };
  const fail = (error: WorkloadApiError): void => {
    if (finish()) settle!.reject(error);
  };
  const cancel = (): void => fail(new WorkloadApiError(CANCELLED, `the Workload API at ${shared.where}: the connection was closed while ${call} waited`));
  timers.push(
    setTimeout(() => {
      const sight = waiter.sight ?? SILENT;
      fail(new WorkloadApiError(sight.code, `the Workload API at ${shared.where}: ${sight.words}; waited ${shared.withinMs} ms for ${call}`));
    }, shared.withinMs),
  );
  if (shared.withinMs > LAST_TRY_BEFORE_MS) {
    timers.push(
      setTimeout(() => {
        if (!done) lastTry();
      }, shared.withinMs - LAST_TRY_BEFORE_MS),
    );
  }
  const see = (sight: Sight): void => {
    if (done) return;
    clearTimeout(silence);
    waiter.sight = sight;
    shared.notices.seen(waiter);
  };
  // A call that has seen anything is in the line already, and this timer is stopped.
  const silence = setTimeout(() => see(SILENT), SILENT_AFTER_MS);
  timers.push(silence);
  shared.cancels.add(cancel);
  // In the line, a call takes its place by when it was made.
  shared.notices.seen(waiter);
  return {
    promise,
    done: () => done,
    see,
    resolve: (value) => {
      if (finish()) settle!.resolve(value);
    },
    reject: fail,
  };
}

/**
 * Time a try's silence on `stream`: once it reaches the agent, its HTTP/2 stream ready, `reached`
 * says whether a call waits on it, and where one does and the try then gives nothing for
 * {@link SILENT_AFTER_MS}, `silent` runs. Returns the way to stop, for a try that gives anything,
 * ends, or is let go.
 */
function quietTry(stream: ClientHttp2Stream, reached: () => boolean, silent: () => void): () => void {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopped = false;
  stream.once('ready', () => {
    if (stopped || !reached()) return;
    timer = setTimeout(silent, SILENT_AFTER_MS);
  });
  return () => {
    stopped = true;
    if (timer !== null) clearTimeout(timer);
    timer = null;
  };
}

/** What a call on a held stream asks of it. */
export interface HeldAsk<T> {
  /** The call's name in its line and its failure. */
  readonly call: string;
  serves(value: T): boolean;
  /** What an answer that does not serve gave. */
  unserved(value: T): Sight;
}

/** A server stream held open, as the Workload API asks: a call answers its latest message. */
export interface Held<T> {
  next(ask: HeldAsk<T>): Promise<T>;
  /** The stream's latest message, while it is open. */
  latest(): T | null;
  /** Open the stream again now, for an answer read afresh. */
  reopen(): void;
  close(): void;
}

/**
 * A server stream, opened now and held: its latest message is kept while it is open, and dropped
 * when it ends, so that no call is answered from a stream that has stopped; it is then opened again
 * at the backoff's next round, or at a waiting call's last try. A stream the agent does not serve,
 * UNIMPLEMENTED, is never opened again. `open` makes the HTTP/2 stream; `decode` reads each message;
 * with `wipe`, each byte received is zeroed once read.
 */
export function heldStream<T>(shared: Shared, open: () => ClientHttp2Stream, decode: (bytes: Uint8Array) => T, wipe = false): Held<T> {
  type Asked = { ask: HeldAsk<T>; waiting: Waiting<T> };
  let asked: Asked[] = [];
  let latest: { value: T } | null = null;
  // What the stream last gave, kept through a try that has not yet reached the agent: an answer, what
  // ended it, or the silence of a try that reached the agent and gave nothing.
  let seen: { value: T } | { failure: CallFailure } | { sight: Sight } | null = null;
  let unserved: CallFailure | null = null;
  let current: ClientHttp2Stream | null = null;
  let stopWaiting: (() => void) | null = null;
  // The way to stop timing the current try's silence.
  let unquiet = (): void => undefined;
  let closed = false;

  const sightFor = (ask: HeldAsk<T>): Sight | null =>
    seen === null ? null : 'value' in seen ? ask.unserved(seen.value) : 'sight' in seen ? seen.sight : sightOf(seen.failure);
  const start = (): void => {
    stopWaiting?.();
    stopWaiting = null;
    if (closed) return;
    let stream: ClientHttp2Stream;
    try {
      stream = open();
    } catch (error) {
      return ended({ kind: 'unreached', cause: (error as Error).message });
    }
    current = stream;
    unquiet();
    unquiet = quietTry(
      stream,
      () => {
        if (current !== stream) return false;
        // The agent is reached: what a try before this one saw is not what the stream sees now.
        seen = null;
        return asked.length > 0;
      },
      () => {
        if (current !== stream) return;
        seen = { sight: SILENT };
        for (const one of [...asked]) one.waiting.see(SILENT);
      },
    );
    readCall(
      stream,
      (bytes) => {
        if (current !== stream) return;
        unquiet();
        let value: T;
        try {
          value = decode(bytes);
        } catch (error) {
          ended({ kind: 'unread', cause: `a message that is not what workloadapi.proto says (${(error as Error).message})` });
          stream.close(constants.NGHTTP2_CANCEL);
          return;
        }
        latest = { value };
        seen = latest;
        shared.backoff.through();
        shared.notices.answered();
        for (const one of [...asked]) {
          if (one.ask.serves(value)) one.waiting.resolve(value);
          else one.waiting.see(one.ask.unserved(value));
        }
      },
      (failure) => {
        if (current !== stream) return;
        unquiet();
        ended(failure ?? { kind: 'ended' });
      },
      wipe,
    );
  };
  const ended = (failure: CallFailure): void => {
    current = null;
    latest = null;
    seen = { failure };
    const sight = sightOf(failure);
    for (const one of [...asked]) {
      if (sight === null) one.waiting.reject(failedAtOnce(failure, shared.where, one.ask.call));
      else one.waiting.see(sight);
    }
    if (closed) return;
    if (failure.kind === 'status' && failure.code === UNIMPLEMENTED) {
      unserved = failure;
      return;
    }
    shared.backoff.failed();
    stopWaiting = shared.backoff.wait(start);
  };
  const lastTry = (): void => {
    if (current === null && !closed && unserved === null) start();
  };

  start();
  return {
    latest: () => (latest === null ? null : latest.value),
    reopen: () => {
      if (closed || unserved !== null) return;
      const before = current;
      // What the held answer showed is not what a call now waits on: nothing is said until the new answer is read.
      seen = null;
      // The new stream is the current one before the old one closes, so the old one's end is not taken for the stream's.
      start();
      before?.close(constants.NGHTTP2_CANCEL);
    },
    next: (ask) => {
      if (latest !== null && ask.serves(latest.value)) return Promise.resolve(latest.value);
      if (unserved !== null) return Promise.reject(failedAtOnce(unserved, shared.where, ask.call));
      const one: Asked = {
        ask,
        waiting: waitingCall<T>(shared, ask.call, lastTry, () => {
          asked = asked.filter((other) => other !== one);
        }),
      };
      asked.push(one);
      const sight = sightFor(ask);
      if (sight !== null) one.waiting.see(sight);
      return one.waiting.promise;
    },
    close: () => {
      closed = true;
      unquiet();
      stopWaiting?.();
      stopWaiting = null;
      const was = current;
      current = null;
      was?.close(constants.NGHTTP2_CANCEL);
    },
  };
}

/** What the unary call asks of each answer. */
export interface UnaryAsk<T> {
  /** The call's name in its line and its failure. */
  readonly call: string;
  serves(value: T): boolean;
  /** What an answer that does not serve gave. */
  unserved(value: T): Sight;
  /** The words of a PERMISSION_DENIED, from what the agent said with it. */
  refused(said: string): string;
}

/** Whether `failure` is the agent refusing a call, PERMISSION_DENIED, rather than one it did not take. */
const refusal = (failure: CallFailure): boolean => failure.kind === 'status' && failure.code === PERMISSION_DENIED;

/**
 * A unary call: sent at once, and where it does not get through, or does not serve, sent again at
 * a backoff's next round, or at its last try. Where the agent could not be reached, or did not serve
 * the call now, that is the connection's backoff. Where the agent refused it, PERMISSION_DENIED, or
 * answered without what it asked for, that is about the identity the call names, and it is the
 * call's own: nothing another call does wakes it or sets it back, and it moves nothing of the
 * connection's. An answer that does not serve got through, and so sets the connection's backoff back
 * to its first step and wakes what waits on it. A try its deadline cuts off is let go, and what the
 * call saw before it stands. A try that reaches the agent and then gives nothing for
 * {@link SILENT_AFTER_MS} is a call that sees an agent that has not answered.
 */
export function unaryCall<T>(shared: Shared, open: () => ClientHttp2Stream, decode: (bytes: Uint8Array) => T, ask: UnaryAsk<T>): Promise<T> {
  let trying: Try<T> | null = null;
  let wake: (() => void) | null = null;
  let unquiet = (): void => undefined;
  const own = connectionBackoff();
  const waiting = waitingCall<T>(
    shared,
    ask.call,
    () => wake?.(),
    () => {
      unquiet();
      trying?.cancel();
      wake?.();
      own.close();
    },
  );
  /** The way to ask, with the silence of each try timed once it reaches the agent. */
  const opened = (): ClientHttp2Stream => {
    const stream = open();
    unquiet = quietTry(stream, () => !waiting.done(), () => waiting.see(SILENT));
    return stream;
  };
  /** Wait for `backoff`'s next round, or for the call's last try or its end. */
  const nextTurn = (backoff: Backoff): Promise<void> =>
    new Promise<void>((resolve) => {
      const woken = (): void => {
        stop();
        wake = null;
        resolve();
      };
      const stop = backoff.wait(woken);
      wake = woken;
    });
  const tries = async (): Promise<void> => {
    while (!waiting.done()) {
      trying = callOnce(opened, decode);
      const tried = await trying.tried;
      unquiet();
      trying = null;
      if (waiting.done()) return;
      let backoff: Backoff;
      if ('value' in tried) {
        shared.backoff.through();
        shared.notices.answered();
        if (ask.serves(tried.value)) return waiting.resolve(tried.value);
        waiting.see(ask.unserved(tried.value));
        backoff = own;
      } else {
        const sight = sightOf(tried.failure, ask.refused);
        if (sight === null) return waiting.reject(failedAtOnce(tried.failure, shared.where, ask.call));
        waiting.see(sight);
        backoff = refusal(tried.failure) ? own : shared.backoff;
      }
      backoff.failed();
      await nextTurn(backoff);
    }
  };
  void tries();
  return waiting.promise;
}
