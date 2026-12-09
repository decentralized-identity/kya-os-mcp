/**
 * A workload reads the SPIFFE Workload API with the library's own client, and a service verifies
 * what it was issued, with no gRPC package installed. The agent is the library's in-process stand-in
 * (`createTestWorkloadApi`), put on a Unix socket by a gRPC writer of the fixture's own: so the
 * client is read as it is installed, over a real HTTP/2 connection, and what the stand-in issues is
 * what the client gives back. Like SPIRE, the agent refuses a call without the security header.
 *
 * The workload asks for its JWT-SVID by name, and the service verifies it against the bundles it
 * reads through `workloadApiBundles`, over a connection of its own. The X.509 bundles the agent
 * serves are read as the stand-in holds them. A start whose entry is not yet
 * synced waits through PERMISSION_DENIED, and is answered once the agent issues. An agent that is
 * down fails a call at its deadline with UNAVAILABLE, saying so, and a verifier given its bundles
 * refuses as `unavailable`, never as forged. Each connection is closed after its case, and the
 * agent goes with the process.
 */
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type Http2Session, type IncomingHttpHeaders, type ServerHttp2Stream } from 'node:http2';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { verifyJwtSvid, workloadApiBundles } from '@kya-os/mcp/spiffe';
import { createTestTrustDomain, createTestWorkloadApi, testTrustBundles } from '@kya-os/mcp/spiffe/testing';
import { connectWorkloadApi, WorkloadApiError } from '@kya-os/mcp/spiffe/workload-api';
import { runCases } from './shared/cases.js';

const AUDIENCE = 'https://records.example';
const PATH = '/ns/agents/sa/planner';
const PLANNER = `spiffe://prod.example${PATH}`;
/** gRPC's status codes the fixture names. */
const STATUS = { INVALID_ARGUMENT: 3, PERMISSION_DENIED: 7, UNIMPLEMENTED: 12, UNAVAILABLE: 14 } as const;

const domain = await createTestTrustDomain('prod.example');
const standIn = createTestWorkloadApi({ domain, path: PATH });

// The messages the agent writes and reads, laid out as workloadapi.proto lays them out.
function varint(value: number): number[] {
  const bytes: number[] = [];
  let rest = value;
  while (rest > 0x7f) {
    bytes.push((rest & 0x7f) | 0x80);
    rest = Math.floor(rest / 128);
  }
  bytes.push(rest);
  return bytes;
}
/** A length-delimited field: a string, bytes, or a message. */
const field = (number: number, bytes: Uint8Array): Buffer => Buffer.concat([Buffer.from([...varint(number * 8 + 2), ...varint(bytes.length)]), bytes]);
const text = (value: string): Buffer => Buffer.from(value, 'utf8');
/**
 * `map<string, bytes> bundles`, in field `number`: JWTBundlesResponse holds it as field 1, and
 * X509BundlesResponse as field 2, after its `repeated bytes crl = 1`.
 */
const bundlesMessage = (number: number, bundles: Readonly<Record<string, Uint8Array>>): Buffer =>
  Buffer.concat(Object.entries(bundles).map(([id, bytes]) => field(number, Buffer.concat([field(1, text(id)), field(2, bytes)]))));
/** JWTSVIDResponse: `repeated JWTSVID svids = 1`, each its `spiffe_id = 1` and `svid = 2`. */
const jwtSvidMessage = (svids: ReadonlyArray<{ spiffeId: string; svid: string }>): Buffer =>
  Buffer.concat(svids.map((svid) => field(1, Buffer.concat([field(1, text(svid.spiffeId)), field(2, text(svid.svid))]))));

/** JWTSVIDRequest: `repeated string audience = 1` and `string spiffe_id = 2`. */
function jwtSvidRequest(bytes: Buffer): { audience: string[]; spiffeId?: string } {
  const audience: string[] = [];
  let spiffeId: string | undefined;
  let at = 0;
  const read = (): number => {
    let value = 0;
    for (let scale = 1; ; scale *= 128) {
      const byte = bytes[at++];
      if (byte === undefined) throw new Error('a request cut short');
      value += (byte & 0x7f) * scale;
      if (byte < 0x80) return value;
    }
  };
  while (at < bytes.length) {
    const key = read();
    if (key % 8 !== 2) throw new Error(`wire type ${key % 8}, which JWTSVIDRequest does not use`);
    const length = read();
    const value = bytes.subarray(at, at + length).toString('utf8');
    at += length;
    if (Math.floor(key / 8) === 1) audience.push(value);
    else if (Math.floor(key / 8) === 2) spiffeId = value;
  }
  return spiffeId === undefined ? { audience } : { audience, spiffeId };
}

/** A gRPC message on the wire: not compressed, its length, then its bytes. */
function framed(message: Buffer): Buffer {
  const head = Buffer.alloc(5);
  head.writeUInt32BE(message.length, 1);
  return Buffer.concat([head, message]);
}

interface Agent {
  readonly address: string;
  /** Where nothing listens: the address of an agent that is down. */
  readonly downAddress: string;
  /** How many FetchJWTSVID calls it has been asked. */
  readonly jwtSvidsAsked: number;
  /** Refuse the next `count` FetchJWTSVID calls with PERMISSION_DENIED, as SPIRE refuses an entry not yet synced. */
  refuseNext(count: number): void;
}

async function startAgent(): Promise<Agent> {
  const folder = mkdtempSync(join(tmpdir(), 'kya-adopter-agent-'));
  process.on('exit', () => rmSync(folder, { recursive: true, force: true }));
  const path = join(folder, 'agent.sock');
  const sessions = new Set<Http2Session>();
  let refusals = 0;
  let jwtSvidsAsked = 0;

  const refuse = (stream: ServerHttp2Stream, code: number, message: string): void =>
    stream.respond({ ':status': 200, 'content-type': 'application/grpc', 'grpc-status': String(code), 'grpc-message': message }, { endStream: true });
  const unary = (stream: ServerHttp2Stream, message: Buffer): void => {
    stream.respond({ ':status': 200, 'content-type': 'application/grpc' }, { waitForTrailers: true });
    stream.once('wantTrailers', () => stream.sendTrailers({ 'grpc-status': '0' }));
    stream.end(framed(message));
  };
  // A streaming RPC's message, and the stream held open after it, as an agent holds it.
  const held = (stream: ServerHttp2Stream, message: Buffer): void => {
    stream.respond({ ':status': 200, 'content-type': 'application/grpc' }, { waitForTrailers: true });
    stream.write(framed(message));
  };
  const answer = async (stream: ServerHttp2Stream, headers: IncomingHttpHeaders, request: Buffer): Promise<void> => {
    if (headers['workload.spiffe.io'] !== 'true') return refuse(stream, STATUS.INVALID_ARGUMENT, 'security header missing from request');
    const rpc = String(headers[':path']).replace(/^\/SpiffeWorkloadAPI\//, '');
    if (rpc === 'FetchJWTSVID') {
      jwtSvidsAsked += 1;
      if (refusals > 0) {
        refusals -= 1;
        return refuse(stream, STATUS.PERMISSION_DENIED, 'no identity issued');
      }
      return unary(stream, jwtSvidMessage((await standIn.fetchJwtSvid(jwtSvidRequest(request))).svids));
    }
    if (rpc === 'FetchJWTBundles') return held(stream, bundlesMessage(1, (await standIn.fetchJwtBundles()).bundles));
    if (rpc === 'FetchX509Bundles') return held(stream, bundlesMessage(2, (await standIn.fetchX509Bundles()).bundles));
    return refuse(stream, STATUS.UNIMPLEMENTED, `unknown method ${rpc}`);
  };

  const server = createServer();
  server.on('session', (session) => {
    sessions.add(session);
    session.on('close', () => sessions.delete(session));
    session.on('error', () => undefined);
  });
  server.on('stream', (stream: ServerHttp2Stream, headers: IncomingHttpHeaders) => {
    const chunks: Buffer[] = [];
    stream.on('data', (chunk: Buffer) => chunks.push(chunk));
    stream.on('error', () => undefined);
    stream.on('end', () => {
      answer(stream, headers, Buffer.concat(chunks).subarray(5)).catch(() => stream.close());
    });
  });
  await new Promise<void>((resolve) => server.listen(path, resolve));
  return {
    address: `unix://${path}`,
    downAddress: `unix://${join(folder, 'down.sock')}`,
    get jwtSvidsAsked() {
      return jwtSvidsAsked;
    },
    refuseNext: (count) => void (refusals = count),
  };
}

const agent = await startAgent();

await runCases('workload-api-client', 'a JWT-SVID asked for through the library\'s own client verifies against the bundles it reads, the X.509 bundles are read as the agent holds them, a start waits through PERMISSION_DENIED, and an agent that is down is UNAVAILABLE', [
  {
    name: 'control: the stand-in issues a JWT-SVID that verifies against its trust domain, in process',
    run: async () => {
      const { svids } = await standIn.fetchJwtSvid({ audience: [AUDIENCE], spiffeId: PLANNER });
      const result = await verifyJwtSvid(svids[0]?.svid, { bundles: testTrustBundles(domain), audience: AUDIENCE });
      assert.ok(result.ok, `refused as ${result.ok ? '' : result.reason}`);
      assert.equal(result.svid.spiffeId.id, PLANNER);
    },
  },
  {
    name: "a JWT-SVID asked for by name verifies against the bundles the service reads over a connection of its own",
    run: async () => {
      const [workload, service] = [connectWorkloadApi({ address: agent.address }), connectWorkloadApi({ address: agent.address })];
      try {
        const { svids } = await workload.fetchJwtSvid({ audience: [AUDIENCE], spiffeId: PLANNER });
        assert.deepEqual(
          svids.map(({ spiffeId }) => spiffeId),
          [PLANNER],
        );
        const result = await verifyJwtSvid(svids[0]?.svid, { bundles: workloadApiBundles(service), audience: AUDIENCE });
        assert.ok(result.ok, `refused as ${result.ok ? '' : result.reason}`);
        assert.deepEqual([result.svid.spiffeId.id, result.svid.audience], [PLANNER, [AUDIENCE]]);
      } finally {
        workload.close();
        service.close();
      }
    },
  },
  {
    name: "the X.509 bundles the agent serves are read through the library's client as it holds them, each trust domain's CA certificates under its name",
    run: async () => {
      const workload = connectWorkloadApi({ address: agent.address });
      try {
        const served = await standIn.fetchX509Bundles();
        assert.ok(Object.keys(served.bundles).length > 0, 'the stand-in serves no X.509 bundle to compare with');
        const read = await workload.fetchX509Bundles();
        assert.deepEqual(
          Object.entries(read.bundles).map(([id, bytes]) => [id, Buffer.from(bytes).toString('base64')]),
          Object.entries(served.bundles).map(([id, bytes]) => [id, Buffer.from(bytes).toString('base64')]),
        );
        assert.deepEqual(read.crl, []);
      } finally {
        workload.close();
      }
    },
  },
  {
    name: 'a start whose entry is not yet synced waits through PERMISSION_DENIED, and is answered once the agent issues',
    run: async () => {
      const workload = connectWorkloadApi({ address: agent.address, answerWithinMs: 5_000 });
      try {
        const before = agent.jwtSvidsAsked;
        agent.refuseNext(2);
        const { svids } = await workload.fetchJwtSvid({ audience: [AUDIENCE], spiffeId: PLANNER });
        assert.deepEqual(
          [svids.map(({ spiffeId }) => spiffeId), agent.jwtSvidsAsked - before],
          [[PLANNER], 3],
        );
      } finally {
        workload.close();
      }
    },
  },
  {
    name: 'an agent that is down fails a call at its deadline with UNAVAILABLE, and a verifier given its bundles refuses as unavailable',
    run: async () => {
      const down = connectWorkloadApi({ address: agent.downAddress, answerWithinMs: 300 });
      try {
        await assert.rejects(down.fetchJwtSvid({ audience: [AUDIENCE], spiffeId: PLANNER }), (error: unknown) => {
          assert.ok(error instanceof WorkloadApiError, `not a WorkloadApiError: ${String(error)}`);
          assert.equal(error.code, STATUS.UNAVAILABLE);
          assert.match(error.message, /: the agent cannot be reached \(.+\); waited 300 ms for fetchJwtSvid of spiffe:\/\/prod\.example\/ns\/agents\/sa\/planner for https:\/\/records\.example$/);
          return true;
        });
        const { svids } = await standIn.fetchJwtSvid({ audience: [AUDIENCE], spiffeId: PLANNER });
        const result = await verifyJwtSvid(svids[0]?.svid, { bundles: workloadApiBundles(down), audience: AUDIENCE, dependencyTimeoutMs: 2_000 });
        assert.equal(result.ok ? 'verified' : result.reason, 'unavailable');
      } finally {
        down.close();
      }
    },
  },
]);
