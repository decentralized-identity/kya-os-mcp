/**
 * A fake SPIFFE Workload API agent for the client's cases: an HTTP/2 server with no TLS, on a Unix
 * socket of its own or on loopback TCP, that answers each RPC as a case scripts it. It speaks gRPC
 * as the Workload API uses it, writes its protocol buffers by hand, apart from the client's own
 * reader, and keeps every call it is asked, with its time, its headers and its request.
 *
 * What it answers is made up, and it is no SPIRE: an agent that ends a stream on cue, never
 * answers, refuses with a status alone, or writes a frame the client must refuse is what SPIRE
 * cannot be made to be on demand.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type Http2Server, type Http2Session, type IncomingHttpHeaders, type ServerHttp2Stream } from 'node:http2';
import { createServer as createNetServer, type AddressInfo, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect } from 'vitest';

/**
 * Node's own timers, taken before a case fakes the global ones: the fake agent and a case's waits on
 * it keep to the wall clock, while the client's waits keep to the faked clock.
 */
const REAL = { setTimeout: globalThis.setTimeout };
/** The wall clock in milliseconds, which faking `performance` leaves alone. */
const wallMs = (): number => Number(process.hrtime.bigint() / 1_000_000n);

/** The RPCs of the Workload API the client makes. */
export type Rpc = 'FetchX509SVID' | 'FetchX509Bundles' | 'FetchJWTSVID' | 'FetchJWTBundles' | 'FetchWITSVID' | 'FetchWITBundles';

/** The one RPC of them that is unary; every other is a server stream. */
const UNARY: Rpc = 'FetchJWTSVID';

/** gRPC's status codes the cases name. */
export const STATUS = { OK: 0, CANCELLED: 1, INVALID_ARGUMENT: 3, NOT_FOUND: 5, PERMISSION_DENIED: 7, UNIMPLEMENTED: 12, INTERNAL: 13, UNAVAILABLE: 14 } as const;

/** What the fake does with one call. */
export type Answer =
  /** Each message at once; a stream is then held open, unless `end` ends it, and a unary call ends with status 0. */
  | { messages: Uint8Array[]; end?: { afterMs: number; code?: number; message?: string } }
  /** A status alone, in the response's headers, as an agent refuses a call. */
  | { refuse: number; message?: string }
  /** The call is taken and never answered. */
  | { silent: true }
  /** An HTTP status other than 200. */
  | { httpStatus: number }
  /** These bytes as the response's data, as they are, and the stream held open: a frame the client must refuse. */
  | { raw: Uint8Array }
  /** The response's headers, and then the stream reset with this HTTP/2 error code, as an agent breaks a call off. */
  | { reset: number }
  /** The response's headers, ending the stream with no gRPC status, which no gRPC server sends. */
  | { noStatus: true }
  /** The response's headers, and then the whole connection sent away with this HTTP/2 error code and closed. */
  | { goAway: number };

/** One call the fake was asked. */
export interface Call {
  rpc: string;
  /** When it was asked, by `performance.now()`: on the faked clock where a case fakes it. */
  at: number;
  headers: IncomingHttpHeaders;
  /** The request's message, its frame taken off. */
  request: Uint8Array;
}

export interface FakeAgent {
  /** Where it listens, as `SPIFFE_ENDPOINT_SOCKET` writes it. */
  readonly address: string;
  /** Every call asked, in order. */
  readonly calls: Call[];
  /** How many HTTP/2 connections were made to it. */
  readonly connections: number;
  /** Answer each call of `rpc` as `script` says, given the call and how many of that RPC came before it. */
  answer(rpc: Rpc, script: (call: Call, index: number) => Answer): void;
  /** Send `message` on every stream of `rpc` it holds open now. */
  send(rpc: Rpc, message: Uint8Array): void;
  /** End every stream of `rpc` it holds open now, with gRPC's status `code`, OK where none is given. */
  end(rpc: Rpc, code?: number): void;
  /** Stop: every connection is ended and nothing listens at the address, as an agent that is down. */
  stop(): Promise<void>;
  /** Listen at the same address again. */
  start(): Promise<void>;
  /** Stop, and take away what it made. */
  close(): Promise<void>;
}

/**
 * Whether a path names a Unix socket here. On Windows, Node listens on a named pipe where it is given
 * a path, and takes none outside `\\.\pipe\`, so there a case's agent listens on loopback TCP alone.
 */
export const UNIX_SOCKETS = process.platform !== 'win32';

/** What a case's agent listens over. */
export type Transport = 'unix' | 'tcp';

/** Each transport a case runs over here: a Unix socket and loopback TCP, or loopback TCP alone. */
export const TRANSPORTS: readonly Transport[] = UNIX_SOCKETS ? ['unix', 'tcp'] : ['tcp'];

/** The transport of a case that names none. */
const FIRST_TRANSPORT: Transport = UNIX_SOCKETS ? 'unix' : 'tcp';

/** A fake agent, listening on a Unix socket of its own, or on loopback TCP at a port the system picks. */
export async function startFakeAgent(over: Transport = FIRST_TRANSPORT): Promise<FakeAgent> {
  const folder = over === 'unix' ? mkdtempSync(join(tmpdir(), 'kya-wl-agent-')) : undefined;
  const path = folder === undefined ? undefined : join(folder, 'agent.sock');
  const calls: Call[] = [];
  const scripts = new Map<string, (call: Call, index: number) => Answer>();
  const counts = new Map<string, number>();
  const held = new Map<string, Set<ServerHttp2Stream>>();
  const sessions = new Set<Http2Session>();
  let connections = 0;
  let port = 0;
  let server: Http2Server | null = null;

  const serve = (stream: ServerHttp2Stream, headers: IncomingHttpHeaders): void => {
    const rpc = String(headers[':path'] ?? '').replace(/^\/SpiffeWorkloadAPI\//, '');
    const chunks: Buffer[] = [];
    stream.on('data', (chunk: Buffer) => chunks.push(chunk));
    stream.on('error', () => undefined);
    stream.on('end', () => {
      const body = Buffer.concat(chunks);
      const call: Call = { rpc, at: performance.now(), headers, request: body.subarray(5) };
      calls.push(call);
      const index = counts.get(rpc) ?? 0;
      counts.set(rpc, index + 1);
      const script = scripts.get(rpc);
      reply(stream, rpc, script === undefined ? { refuse: STATUS.UNIMPLEMENTED, message: `unknown method ${rpc}` } : script(call, index));
    });
  };

  const reply = (stream: ServerHttp2Stream, rpc: string, answer: Answer): void => {
    if (stream.destroyed) return;
    if ('refuse' in answer) {
      stream.respond({ ':status': 200, 'content-type': 'application/grpc', 'grpc-status': String(answer.refuse), 'grpc-message': answer.message ?? '' }, { endStream: true });
      return;
    }
    if ('httpStatus' in answer) {
      stream.respond({ ':status': answer.httpStatus }, { endStream: true });
      return;
    }
    if ('noStatus' in answer) {
      stream.respond({ ':status': 200, 'content-type': 'application/grpc' }, { endStream: true });
      return;
    }
    stream.respond({ ':status': 200, 'content-type': 'application/grpc' }, { waitForTrailers: true });
    if ('reset' in answer) return void stream.close(answer.reset);
    if ('goAway' in answer) {
      stream.session?.goaway(answer.goAway);
      stream.session?.destroy();
      return;
    }
    if ('silent' in answer) return void keep(stream, rpc);
    if ('raw' in answer) {
      stream.write(answer.raw);
      return void keep(stream, rpc);
    }
    for (const message of answer.messages) stream.write(frame(message));
    const end = answer.end ?? (rpc === UNARY ? { afterMs: 0 } : undefined);
    if (end === undefined) return void keep(stream, rpc);
    keep(stream, rpc);
    REAL.setTimeout(() => finish(stream, end.code ?? STATUS.OK, end.message ?? ''), end.afterMs);
  };

  /** End `stream` with a gRPC status in its trailers, where it is still open. */
  const finish = (stream: ServerHttp2Stream, code: number, message = ''): void => {
    if (stream.destroyed || stream.closed) return;
    stream.once('wantTrailers', () => stream.sendTrailers({ 'grpc-status': String(code), 'grpc-message': message }));
    stream.end();
  };

  const keep = (stream: ServerHttp2Stream, rpc: string): void => {
    const open = held.get(rpc) ?? new Set<ServerHttp2Stream>();
    held.set(rpc, open);
    open.add(stream);
    stream.on('close', () => open.delete(stream));
  };

  const start = async (): Promise<void> => {
    const made = createServer();
    made.on('session', (session) => {
      connections += 1;
      sessions.add(session);
      session.on('close', () => sessions.delete(session));
      session.on('error', () => undefined);
    });
    made.on('stream', serve);
    await new Promise<void>((resolve, reject) => {
      made.once('error', reject);
      if (path !== undefined) made.listen(path, resolve);
      else made.listen(port, '127.0.0.1', resolve);
    });
    if (path === undefined) port = (made.address() as AddressInfo).port;
    server = made;
  };

  const stop = async (): Promise<void> => {
    const stopping = server;
    server = null;
    if (stopping === null) return;
    for (const session of sessions) session.destroy();
    await new Promise<void>((resolve) => stopping.close(() => resolve()));
    if (path !== undefined) rmSync(path, { force: true });
  };

  await start();
  return {
    address: path !== undefined ? `unix://${path}` : `tcp://127.0.0.1:${port}`,
    calls,
    get connections() {
      return connections;
    },
    answer: (rpc, script) => void scripts.set(rpc, script),
    send: (rpc, message) => {
      for (const stream of held.get(rpc) ?? []) if (!stream.destroyed) stream.write(frame(message));
    },
    end: (rpc, code = STATUS.OK) => {
      for (const stream of [...(held.get(rpc) ?? [])]) finish(stream, code);
    },
    stop,
    start,
    close: async () => {
      await stop();
      if (folder !== undefined) rmSync(folder, { recursive: true, force: true });
    },
  };
}

/** A listener that takes each connection and never says a word on it, as an agent whose HTTP/2 never opens. */
export interface MuteListener {
  /** Where it listens, as `SPIFFE_ENDPOINT_SOCKET` writes it. */
  readonly address: string;
  /** How many bytes the connections to it have sent. */
  readonly heard: number;
  close(): Promise<void>;
}

/** A listener that says nothing, on a Unix socket of its own or on loopback TCP at a port the system picks. */
export async function startMuteListener(over: Transport = FIRST_TRANSPORT): Promise<MuteListener> {
  const folder = over === 'unix' ? mkdtempSync(join(tmpdir(), 'kya-wl-mute-')) : undefined;
  const path = folder === undefined ? undefined : join(folder, 'agent.sock');
  const sockets = new Set<Socket>();
  let heard = 0;
  const server = createNetServer((socket) => {
    sockets.add(socket);
    socket.on('data', (chunk: Buffer) => void (heard += chunk.length));
    socket.on('error', () => undefined);
    socket.on('close', () => sockets.delete(socket));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    if (path !== undefined) server.listen(path, resolve);
    else server.listen(0, '127.0.0.1', resolve);
  });
  return {
    address: path !== undefined ? `unix://${path}` : `tcp://127.0.0.1:${(server.address() as AddressInfo).port}`,
    get heard() {
      return heard;
    },
    close: async () => {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (folder !== undefined) rmSync(folder, { recursive: true, force: true });
    },
  };
}

/** Wait `ms` milliseconds of the wall clock. */
export const pause = (ms: number): Promise<void> => new Promise((resolve) => REAL.setTimeout(resolve, ms));

/**
 * Wait, on the wall clock, up to `withinMs`, for `test` to hold, and fail the case where it does
 * not, naming what it waited for: a wait that runs out never lets a case go on to move a faked clock.
 */
export async function until(test: () => boolean, withinMs = 3_000): Promise<void> {
  const by = wallMs() + withinMs;
  while (!test()) {
    if (wallMs() >= by) {
      expect(test(), `waited ${withinMs} ms for ${String(test)}`).toBe(true);
      return;
    }
    await pause(5);
  }
}

/** One gRPC message frame: uncompressed, its length, the message. */
export function frame(message: Uint8Array, compressed = false): Uint8Array {
  const out = Buffer.alloc(5 + message.length);
  out[0] = compressed ? 1 : 0;
  out.writeUInt32BE(message.length, 1);
  out.set(message, 5);
  return out;
}

/** A protocol buffers field: its number, and text, bytes, or a message of fields of its own. */
export type Field = readonly [number, string | Uint8Array | readonly Field[]];

/** A message of length-delimited fields, in the order given, each written as protocol buffers write it. */
export function message(...fields: readonly Field[]): Uint8Array {
  const parts: Buffer[] = [];
  for (const [number, value] of fields) {
    const bytes = typeof value === 'string' ? Buffer.from(value, 'utf8') : value instanceof Uint8Array ? Buffer.from(value) : Buffer.from(message(...value));
    parts.push(varint((number << 3) | 2), varint(bytes.length), bytes);
  }
  return Buffer.concat(parts);
}

function varint(value: number): Buffer {
  const out: number[] = [];
  let left = value;
  while (left > 0x7f) {
    out.push((left & 0x7f) | 0x80);
    left = Math.floor(left / 128);
  }
  out.push(left);
  return Buffer.from(out);
}

/** The entries of a protocol buffers map, as field `number` of its message. */
const mapFields = (number: number, entries: Readonly<Record<string, string | Uint8Array>>): Field[] =>
  Object.entries(entries).map(([key, value]): Field => [number, [[1, key], [2, value]]]);

/** `X509SVIDResponse`. */
export function x509SvidResponse(svids: ReadonlyArray<{ spiffeId: string; x509Svid: Uint8Array; x509SvidKey: Uint8Array; bundle: Uint8Array; hint?: string }>, federatedBundles: Readonly<Record<string, Uint8Array>> = {}): Uint8Array {
  return message(
    ...svids.map((svid): Field => [1, [[1, svid.spiffeId], [2, svid.x509Svid], [3, svid.x509SvidKey], [4, svid.bundle], ...(svid.hint === undefined ? [] : [[5, svid.hint] as Field])]]),
    ...mapFields(3, federatedBundles),
  );
}

/** `X509BundlesResponse`. */
export const x509BundlesResponse = (bundles: Readonly<Record<string, Uint8Array>>): Uint8Array => message(...mapFields(2, bundles));

/** `JWTSVIDResponse`. */
export const jwtSvidResponse = (svids: ReadonlyArray<{ spiffeId: string; svid: string; hint?: string }>): Uint8Array =>
  message(...svids.map((svid): Field => [1, [[1, svid.spiffeId], [2, svid.svid], ...(svid.hint === undefined ? [] : [[3, svid.hint] as Field])]]));

/** `JWTBundlesResponse`. */
export const jwtBundlesResponse = (bundles: Readonly<Record<string, Uint8Array>>): Uint8Array => message(...mapFields(1, bundles));

/** `WITSVIDResponse`. */
export const witSvidResponse = (svids: ReadonlyArray<{ spiffeId: string; witSvid: string; witSvidKey: string; hint?: string }>): Uint8Array =>
  message(...svids.map((svid): Field => [1, [[1, svid.spiffeId], [2, svid.witSvid], [3, svid.witSvidKey], ...(svid.hint === undefined ? [] : [[4, svid.hint] as Field])]]));

/** `WITBundlesResponse`. */
export const witBundlesResponse = (bundles: Readonly<Record<string, string>>): Uint8Array => message(...mapFields(1, bundles));

/** Each length-delimited field of a request, as `[number, text]`, in order: what a client asked for. */
export function requestFields(request: Uint8Array): Array<[number, string]> {
  const fields: Array<[number, string]> = [];
  let at = 0;
  const read = (): number => {
    let value = 0;
    for (let shift = 0; ; shift += 7) {
      const byte = request[at++] ?? 0;
      value += (byte & 0x7f) * 2 ** shift;
      if ((byte & 0x80) === 0) return value;
    }
  };
  while (at < request.length) {
    const tag = read();
    const length = read();
    fields.push([Math.floor(tag / 8), Buffer.from(request.subarray(at, at + length)).toString('utf8')]);
    at += length;
  }
  return fields;
}
