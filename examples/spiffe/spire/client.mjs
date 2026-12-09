#!/usr/bin/env node
/**
 * A workload reads SPIRE's Workload API with the library's own client, as an adopter installs it:
 * the packed `@kya-os/mcp` and its dependencies, and no gRPC package. check.sh runs it in a node
 * container of its own that shares the agent's processes, as the user the agent attests to the
 * workload, with no network: the agent's socket, at SPIFFE_ENDPOINT_SOCKET, is all it reaches.
 *
 * Every RPC the client fills is asked of the agent, and what it answers is verified with the
 * library, each verifier reading its trust bundles through `workloadApiBundles` over the same
 * connection: the X.509-SVID in a mutual TLS handshake on the loopback, the JWT-SVID and the
 * WIT-SVID asked for by name, and the bundles of all three. A second connection, with a deadline of
 * two seconds, asks for the identity of another workload, which SPIRE issued to that workload and
 * not to this one, and reads what each call fails with. The operator's lines the client writes come
 * out as they are written.
 *
 *   node client.mjs   (in the folder the package is installed in)
 *
 * It prints one line per check, sets exit code 1 if any check is not what it should be, and ends by
 * itself once its connections are closed: check.sh says so where it does not.
 */
import { X509Certificate, constants, createPrivateKey } from 'node:crypto';
import { once } from 'node:events';
import { readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { connect, createServer } from 'node:tls';
import { certificatesIn, verifyJwtSvid, verifyX509Svid, workloadApiBundles } from '@kya-os/mcp/spiffe';
import { connectWorkloadApi, WorkloadApiError } from '@kya-os/mcp/spiffe/workload-api';
import { createWorkloadIdentityVerifier, holdWit, signWorkloadProof } from '@kya-os/mcp/wimse';
import { MemoryNonceCacheProvider } from '@kya-os/mcp/providers';

const TRUST_DOMAIN = 'spiffe://lab.example';
const WORKLOAD = `${TRUST_DOMAIN}/agents/runbook`;
const INTRUDER = `${TRUST_DOMAIN}/workloads/intruder`;
const AUDIENCE = 'https://records.lab.example';
const ADDRESS = process.env.SPIFFE_ENDPOINT_SOCKET;
/** The deadline of the connection that asks for another workload's identity: each of its calls waits this long. */
const REFUSED_WITHIN_MS = 2_000;

let failed = 0;
const check = (name, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) failed += 1;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}: ${JSON.stringify(got)}${ok ? '' : ` (wanted ${JSON.stringify(want)})`}`);
};
/** A check of what `run` gives: what it throws is what the check got, so a failure is a FAIL line, not a stack. */
const step = async (name, want, run) => {
  let got;
  try {
    got = await run();
  } catch (error) {
    got = `threw ${error instanceof Error ? `${error.name}: ${error.message}` : String(error)}`;
  }
  check(name, got, want);
};
/** What a call failed with, as the operator reads it: its gRPC code and its message. */
const failureOf = (call) =>
  call.then(
    () => 'answered',
    (error) => (error instanceof WorkloadApiError ? [error.code, error.message] : `threw ${String(error)}`),
  );

// What the workload installed: the library and what it depends on, and nothing that speaks gRPC.
const modules = new URL('node_modules/', import.meta.url);
const installed = readdirSync(modules)
  .filter((name) => !name.startsWith('.'))
  .flatMap((name) => (name.startsWith('@') ? readdirSync(new URL(`${name}/`, modules)).map((inner) => `${name}/${inner}`) : [name]))
  .sort();
check('the workload installs the library and its three dependencies, and nothing else', installed, ['@kya-os/mcp', 'jose', 'json-canonicalize', 'zod']);
await step('no gRPC package can be loaded', 'MODULE_NOT_FOUND', async () => {
  try {
    return `resolved at ${createRequire(import.meta.url).resolve('@grpc/grpc-js')}`;
  } catch (error) {
    return error.code;
  }
});

// One connection, at SPIFFE_ENDPOINT_SOCKET, and one source of trust bundles over it for every verifier.
const workloadApi = connectWorkloadApi();
const bundles = workloadApiBundles(workloadApi);

await step('FetchX509SVID answers the X.509-SVID of the workload the agent attests by its user', [WORKLOAD], async () =>
  (await workloadApi.fetchX509Svid()).svids.map(({ spiffeId }) => spiffeId),
);
await step('FetchX509Bundles, FetchJWTBundles and FetchWITBundles each answer the bundle of the trust domain', [[TRUST_DOMAIN], [TRUST_DOMAIN], [TRUST_DOMAIN]], async () => [
  Object.keys((await workloadApi.fetchX509Bundles()).bundles),
  Object.keys((await workloadApi.fetchJwtBundles()).bundles),
  Object.keys((await workloadApi.fetchWitBundles()).bundles),
]);
await step("the X.509-SVID's bundle is the trust domain's that FetchX509Bundles serves", 'the same certificates', async () => {
  const [svid] = (await workloadApi.fetchX509Svid()).svids;
  const served = (await workloadApi.fetchX509Bundles()).bundles[TRUST_DOMAIN];
  return served !== undefined && Buffer.compare(Buffer.from(svid.bundle), Buffer.from(served)) === 0 ? 'the same certificates' : 'other certificates';
});

await step("in a mutual TLS handshake on the loopback, each side verifies the other's X.509-SVID against the bundles the agent serves", [WORKLOAD, WORKLOAD], async () => {
  const [svid] = (await workloadApi.fetchX509Svid()).svids;
  const credentials = {
    key: createPrivateKey({ key: Buffer.from(svid.x509SvidKey), format: 'der', type: 'pkcs8' }).export({ format: 'pem', type: 'pkcs8' }),
    cert: certificatesIn(svid.x509Svid)
      .map((der) => new X509Certificate(der).toString())
      .join(''),
  };
  const verified = (socket) => verifyX509Svid(socket, { bundles }).then((result) => (result.ok ? result.svid.spiffeId.id : result.reason));
  // Neither side checks the other against a CA store of its own, or by host name: the SPIFFE ID is
  // what is verified, and the library verifies it. No session is resumed, as the verifier asks.
  const server = createServer({ ...credentials, requestCert: true, rejectUnauthorized: false, secureOptions: constants.SSL_OP_NO_TICKET });
  const serverSide = new Promise((resolve) => {
    server.once('secureConnection', (socket) => resolve(verified(socket)));
    server.once('tlsClientError', (error) => resolve(`no handshake: ${error.message}`));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const client = connect({ host: '127.0.0.1', port: server.address().port, ...credentials, rejectUnauthorized: false });
  try {
    await once(client, 'secureConnect');
    return await Promise.all([serverSide, verified(client)]);
  } finally {
    client.destroy();
    server.close();
  }
});

await step('FetchJWTSVID answers the JWT-SVID asked for by name, which verifies for its audience', [[WORKLOAD], WORKLOAD], async () => {
  const { svids } = await workloadApi.fetchJwtSvid({ audience: [AUDIENCE], spiffeId: WORKLOAD });
  const result = await verifyJwtSvid(svids[0]?.svid, { bundles, audience: AUDIENCE });
  return [svids.map(({ spiffeId }) => spiffeId), result.ok ? result.svid.spiffeId.id : result.reason];
});

const verifier = createWorkloadIdentityVerifier({
  bundles,
  audience: AUDIENCE,
  workloadProofs: { targets: [AUDIENCE], replay: new MemoryNonceCacheProvider() },
});
const request = { method: 'POST', path: '/records/read' };
await step('FetchWITSVID answers the WIT-SVID asked for by name, which verifies with a proof the workload signs for this request', [[WORKLOAD], [WORKLOAD, 'wit']], async () => {
  const { svids } = await workloadApi.fetchWitSvid({ spiffeId: WORKLOAD });
  const [{ spiffeId, witSvid, witSvidKey }] = svids;
  const held = await holdWit({ spiffeId, witSvid, witSvidKey });
  const proof = await signWorkloadProof(held, { target: `${AUDIENCE}${request.path}`, method: request.method });
  const result = await verifier.verify({ wit: held.token, proof, request });
  return [svids.map((svid) => svid.spiffeId), result.ok ? [result.identity.spiffeId, result.identity.form] : [result.reason, result.detail]];
});

// Another workload's identity, asked for by name on a connection whose held X.509-SVID stream shows
// what this process holds. SPIRE refuses the JWT-SVID, and the WIT stream has only this workload's:
// each call waits to its deadline, and fails saying what it last saw.
const refusing = connectWorkloadApi({ answerWithinMs: REFUSED_WITHIN_MS });
await step('a second connection is answered as the same workload', [WORKLOAD], async () => (await refusing.fetchX509Svid()).svids.map(({ spiffeId }) => spiffeId));
const [jwtRefused, witUnserved] = await Promise.all([
  failureOf(refusing.fetchJwtSvid({ audience: [AUDIENCE], spiffeId: INTRUDER })),
  failureOf(refusing.fetchWitSvid({ spiffeId: INTRUDER })),
]);
check('FetchJWTSVID of another workload waits through PERMISSION_DENIED, and fails at its deadline naming the identity this process holds', jwtRefused, [
  7,
  `the Workload API at ${ADDRESS}: no JWT-SVID of ${INTRUDER} is issued to this process (PERMISSION_DENIED, "no identity issued"), which holds the identity of ${WORKLOAD}; waited ${REFUSED_WITHIN_MS} ms for fetchJwtSvid of ${INTRUDER} for ${AUDIENCE}`,
]);
check('FetchWITSVID of another workload is never answered with it, and fails at its deadline as NOT_FOUND', witUnserved, [
  5,
  `the Workload API at ${ADDRESS}: only the identity of ${WORKLOAD} is issued; waited ${REFUSED_WITHIN_MS} ms for fetchWitSvid of ${INTRUDER}`,
]);

// A process that is done lets go of its connections, and a call after that is not asked.
workloadApi.close();
refusing.close();
check('a call after close() is not asked, and fails as CANCELLED', await failureOf(workloadApi.fetchX509Svid()), [
  1,
  `the Workload API at ${ADDRESS}: the connection is closed, and fetchX509Svid was not asked`,
]);

process.exitCode = failed === 0 ? 0 : 1;
