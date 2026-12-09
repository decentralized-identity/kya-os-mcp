/**
 * gRPC, as much of it as the Workload API uses, over Node's own HTTP/2: the address, the 5-byte
 * message frame, a call read to its status, and a unary call tried once. What a call makes of how
 * it ended, and when it tries again, is the waiting's, in `workload-api-wait.ts`.
 *
 * It leaves out TLS, which the Workload API never uses; compression, which it never asks for, so a
 * compressed message is refused; `grpc-timeout`, as a deadline is the client's own; keepalive,
 * name resolution, load balancing, retry policy and service config; metadata other than the
 * security header; and client and bidirectional streaming, which the Workload API has none of.
 */
import { constants, type ClientHttp2Stream, type IncomingHttpHeaders } from 'node:http2';
import { isIP } from 'node:net';
import { sanitizeForMessage } from '../../utils/message-text.js';

/** A Workload API call that failed, with gRPC's status `code` for what it last saw. */
export class WorkloadApiError extends Error {
  readonly code: number;

  constructor(code: number, message: string) {
    super(message);
    this.name = 'WorkloadApiError';
    this.code = code;
  }
}

/** gRPC's status codes, by the names gRPC gives them. */
const STATUS_NAMES = [
  'OK',
  'CANCELLED',
  'UNKNOWN',
  'INVALID_ARGUMENT',
  'DEADLINE_EXCEEDED',
  'NOT_FOUND',
  'ALREADY_EXISTS',
  'PERMISSION_DENIED',
  'RESOURCE_EXHAUSTED',
  'FAILED_PRECONDITION',
  'ABORTED',
  'OUT_OF_RANGE',
  'UNIMPLEMENTED',
  'INTERNAL',
  'UNAVAILABLE',
  'DATA_LOSS',
  'UNAUTHENTICATED',
] as const;
export const CANCELLED = 1;
export const NOT_FOUND = 5;
export const PERMISSION_DENIED = 7;
export const UNIMPLEMENTED = 12;
export const INTERNAL = 13;
export const UNAVAILABLE = 14;

/** gRPC's name for status `code`, or the number where gRPC names none. */
export const statusName = (code: number): string => STATUS_NAMES[code] ?? `status ${code}`;

/** The largest message the client reads, gRPC's own default: 4 MiB. */
export const MAX_MESSAGE_BYTES = 4 * 1024 * 1024;

/** How a call ended, where it did not end as asked. */
export type CallFailure =
  /** The agent could not be reached, as Node said why. */
  | { kind: 'unreached'; cause: string }
  /** The call broke off before the agent ended it, as Node said, where it said. */
  | { kind: 'cut'; cause?: string }
  /** The agent answered with an HTTP status other than 200. */
  | { kind: 'http'; status: string }
  /** The agent ended the call with a gRPC status other than 0, and what it said, decoded where it decodes. */
  | { kind: 'status'; code: number; said: string }
  /** A held stream ended with status 0. */
  | { kind: 'ended' }
  /** The agent sent what the client does not read. */
  | { kind: 'unread'; cause: string };

/** Where an address points, as `SPIFFE_ENDPOINT_SOCKET` writes it: a socket's absolute path, or an IP address and port. */
export type Target = { path: string } | { host: string; port: number };

/**
 * The target of `unix:///path`, `unix:/path` or `tcp://ip:port`, as the SPIFFE Workload Endpoint
 * standard writes an address: a Unix path is absolute and has no authority, and a TCP host is an IP
 * address, with a port. A query or a fragment is no part of either.
 *
 * @throws {TypeError} for any other.
 */
export function targetOf(address: string): Target {
  const unix = /^unix:\/\/(\/[^\0\s?#]+)$/.exec(address) ?? /^unix:(\/(?!\/)[^\0\s?#]+)$/.exec(address);
  if (unix !== null) return { path: unix[1]! };
  const tcp = /^tcp:\/\/(?:\[([0-9A-Fa-f:.]+)\]|(\d{1,3}(?:\.\d{1,3}){3})):(\d{1,5})$/.exec(address);
  if (tcp !== null) {
    const host = tcp[1] ?? tcp[2]!;
    const port = Number(tcp[3]);
    if (isIP(host) === (tcp[1] === undefined ? 4 : 6) && port >= 1 && port <= 65_535) return { host, port };
  }
  throw new TypeError(
    `connectWorkloadApi: an address is unix:///path or tcp://ip:port, as SPIFFE_ENDPOINT_SOCKET writes it: got ${JSON.stringify(sanitizeForMessage(address))}`,
  );
}

/** One gRPC message frame: uncompressed, its length, the message. */
export function frameOf(message: Uint8Array): Buffer {
  const frame = Buffer.alloc(5 + message.length);
  frame.writeUInt32BE(message.length, 1);
  frame.set(message, 5);
  return frame;
}

/**
 * Read a gRPC call's response from `stream`: each message to `onMessage`, then its end to `onEnd`,
 * null for status 0 and a {@link CallFailure} for anything else. With `wipe`, each byte received
 * is zeroed once read: a message once `onMessage` has it, a chunk once it is copied, and part of a
 * message when the call ends before the rest.
 */
export function readCall(stream: ClientHttp2Stream, onMessage: (bytes: Uint8Array) => void, onEnd: (failure: CallFailure | null) => void, wipe = false): void {
  let buffered: Buffer = Buffer.alloc(0);
  let status: { code: number; said: string } | null = null;
  let done = false;
  const finish = (failure: CallFailure | null): void => {
    if (done) return;
    done = true;
    if (wipe) buffered.fill(0);
    onEnd(failure);
  };
  const statusIn = (headers: IncomingHttpHeaders): void => {
    const code = headers['grpc-status'];
    if (typeof code !== 'string') return;
    const said = headers['grpc-message'];
    status = { code: Number(code), said: typeof said === 'string' ? percentDecoded(said) : '' };
  };
  stream.on('response', (headers) => {
    if (headers[':status'] === 200) return statusIn(headers);
    finish({ kind: 'http', status: String(headers[':status']) });
    stream.close(constants.NGHTTP2_CANCEL);
  });
  stream.on('trailers', statusIn);
  stream.on('data', (chunk: Buffer) => {
    if (done) {
      if (wipe) chunk.fill(0);
      return;
    }
    if (buffered.length === 0) buffered = chunk;
    else {
      const joined = Buffer.concat([buffered, chunk]);
      if (wipe) {
        buffered.fill(0);
        chunk.fill(0);
      }
      buffered = joined;
    }
    while (buffered.length >= 5) {
      const length = buffered.readUInt32BE(1);
      if (buffered[0] !== 0 || length > MAX_MESSAGE_BYTES) {
        const cause = buffered[0] !== 0 ? 'a compressed message, which this client does not read' : `a ${length}-byte message, over the ${MAX_MESSAGE_BYTES} bytes this client reads`;
        finish({ kind: 'unread', cause });
        stream.close(constants.NGHTTP2_CANCEL);
        return;
      }
      if (buffered.length < 5 + length) break;
      const message = buffered.subarray(5, 5 + length);
      buffered = buffered.subarray(5 + length);
      onMessage(message);
      if (wipe) message.fill(0);
    }
  });
  // Node gives a stream it could not connect for the error that stopped the connection, as its cause.
  // A stream the agent reset is cut off and no more: Node 24.22.3 says nothing of a reset, where
  // earlier releases name its code, so its words would turn on Node's patch release.
  stream.on('error', (error: Error & { code?: string }) => {
    if (error.cause instanceof Error) return finish({ kind: 'unreached', cause: error.cause.message });
    finish(error.code === 'ERR_HTTP2_STREAM_ERROR' ? { kind: 'cut' } : { kind: 'cut', cause: error.message });
  });
  stream.on('close', () => {
    const ended = status as { code: number; said: string } | null;
    if (ended === null) return finish({ kind: 'cut' });
    finish(ended.code === 0 ? null : { kind: 'status', code: ended.code, said: ended.said });
  });
}

/** What one try of a unary call came to: the message it was answered with, or how it failed. */
export type Tried<T> = { value: T } | { failure: CallFailure };

/** One try of a unary call: what it comes to, and the way to cut it off, after which it comes to a failure. */
export interface Try<T> {
  readonly tried: Promise<Tried<T>>;
  cancel(): void;
}

/**
 * One try of a unary call, with no time of its own: the call it is made for keeps the deadline. A
 * stream `open` cannot make is a failure to reach the agent.
 */
export function callOnce<T>(open: () => ClientHttp2Stream, decode: (bytes: Uint8Array) => T): Try<T> {
  let stream: ClientHttp2Stream;
  try {
    stream = open();
  } catch (error) {
    return { tried: Promise.resolve({ failure: { kind: 'unreached', cause: (error as Error).message } }), cancel: () => undefined };
  }
  const tried = new Promise<Tried<T>>((resolve) => {
    let answer: { value: T } | null = null;
    let settled = false;
    const settle = (tried: Tried<T>): void => {
      if (settled) return;
      settled = true;
      resolve(tried);
    };
    readCall(
      stream,
      (bytes) => {
        if (answer !== null || settled) return;
        try {
          answer = { value: decode(bytes) };
        } catch (error) {
          settle({ failure: { kind: 'unread', cause: `a message that is not what workloadapi.proto says (${(error as Error).message})` } });
          stream.close(constants.NGHTTP2_CANCEL);
        }
      },
      (failure) => settle(failure !== null ? { failure } : (answer ?? { failure: { kind: 'unread', cause: 'no message, where the Workload API answers with one' } })),
    );
  });
  return { tried, cancel: () => stream.close(constants.NGHTTP2_CANCEL) };
}

/** grpc-message as gRPC percent-encodes it, decoded; as it came, where its encoding is not one. */
function percentDecoded(said: string): string {
  try {
    return decodeURIComponent(said);
  } catch {
    return said;
  }
}
