#!/usr/bin/env node
/**
 * Verify what SPIRE issued with the library's own verifiers: the JWT-SVID, the WIT-SVID with a proof
 * the workload signs with the key SPIRE gave it, the binding of an agent to that workload by its
 * deployment issuer, which another workload of the same trust domain does not pass, and a WIT
 * issued after the server's authorities rotate, which verifies because the bundle document is read
 * again.
 *
 * The workload's side is the library's own, as an adopter writes it: `holdWit` and
 * `signWorkloadProof` of `@kya-os/mcp/wimse`, and the bundle is read with `bundleDocumentSource`
 * of `@kya-os/mcp/spiffe`. Each is imported from the source of that entry point, as the other
 * examples are, so it runs with no build: `check.sh` runs it with tsx.
 *
 *   tsx verify.mjs <folder up.sh wrote to>
 *
 * Midway it has `up.sh --rotate` wait for the server's next WIT authority. It prints one line per
 * check and exits 1 if any check is not what it should be.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { exportJWK, generateKeyPair } from 'jose';
import { ed25519SignerFromJwk } from '../../../src/card/index.js';
import { createDidKeyResolver } from '../../../src/delegation/index.js';
import { bundleDocumentSource, issueAgentDeployment, verifyAgentDeployment, verifyJwtSvid } from '../../../src/integrations/spiffe/index.js';
import { createWorkloadIdentityVerifier, holdWit, signWorkloadProof } from '../../../src/integrations/wimse/index.js';
import { didKeyFragment, generateDidKeyFromBytes } from '../../../src/index.js';
import { MemoryNonceCacheProvider } from '../../../src/providers/index.js';

const here = fileURLToPath(new URL('.', import.meta.url));
const out = resolve(process.argv[2] ?? '.');
const read = (name) => JSON.parse(readFileSync(join(out, name), 'utf8'));
const TRUST_DOMAIN = 'lab.example';
const AUDIENCE = 'https://records.lab.example';
const WORKLOAD = `spiffe://${TRUST_DOMAIN}/agents/runbook`;
/** The bundle `spire-server bundle show -format spiffe` printed, read again for each question once the last read has settled: the one trust bundle source of every verifier. */
const bundles = bundleDocumentSource({ trustDomain: TRUST_DOMAIN, read: () => read('bundle.json') });
/** The authorities of WITs the document held when the run began. */
const firstWitAuthorities = read('bundle.json').keys.filter((key) => key.use === 'wit-svid').map((key) => key.kid);

let failed = 0;
/** What a verifier refused with, its reason and its refusal code (SPEC-WORKLOAD.md Appendix A), or that it did not refuse. */
const refusal = (result) => (result.ok ? 'verified' : [result.reason, result.code]);
const check = (name, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) failed += 1;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}: ${JSON.stringify(got)}${ok ? '' : ` (wanted ${JSON.stringify(want)})`}`);
};

const jwtSvid = read('jwt-svid.json')[0].svids[0].svid;
const svid = await verifyJwtSvid(jwtSvid, { bundles, audience: AUDIENCE });
check('a JWT-SVID from SPIRE verifies', svid.ok ? svid.svid.spiffeId.id : svid.reason, WORKLOAD);
const elsewhere = await verifyJwtSvid(jwtSvid, { bundles, audience: 'https://another.lab.example' });
check('the same JWT-SVID at another audience is refused', refusal(elsewhere), ['audience', 'audience_mismatch']);

/** The WIT-SVID in `name`, held with the key SPIRE made for it, as the workload holds them. */
const heldWit = (name) => {
  const { spiffe_id: spiffeId, wit_svid: witSvid, wit_svid_key: witSvidKey } = read(name)[0].svids[0];
  return holdWit({ spiffeId, witSvid, witSvidKey });
};
const held = await heldWit('wit-svid.json');
const verifier = createWorkloadIdentityVerifier({
  bundles,
  audience: AUDIENCE,
  workloadProofs: { targets: [AUDIENCE], replay: new MemoryNonceCacheProvider() },
});
const request = { method: 'POST', path: '/records/read' };
const proofFor = (wit, path = request.path) => signWorkloadProof(wit, { target: `${AUDIENCE}${path}`, method: request.method });
const proof = await proofFor(held);
const first = await verifier.verify({ wit: held.token, proof, request });
check('a WIT-SVID from SPIRE verifies with a proof for this request', first.ok ? [first.identity.spiffeId, first.identity.form] : [first.reason, first.detail], [WORKLOAD, 'wit']);
const again = await verifier.verify({ wit: held.token, proof, request });
check('the same proof presented again is refused', refusal(again), ['proof-replayed', 'workload_replayed']);
const moved = await verifier.verify({ wit: held.token, proof: await proofFor(held, '/records/export'), request });
check('a proof made for another path is refused', refusal(moved), ['proof-audience', 'audience_mismatch']);
const bare = await verifier.verify({ wit: held.token });
check('a WIT with no proof is refused', refusal(bare), ['proof-request', 'workload_malformed']);

// The binding: a deployment issuer says which workload the agent runs as, and the verifier holds the
// workload SPIRE attested to it. The agent's Responsible Party, the root issuer of its chain, is
// another party: the verifier accepts it for the trust domain, and believes the deployment issuer
// about the trust domain's workloads. All are did:key identities, which resolve with no network.
const didKeyIdentity = async () => {
  const { privateKey } = await generateKeyPair('EdDSA', { extractable: true });
  const { x = '', d = '' } = await exportJWK(privateKey);
  const did = generateDidKeyFromBytes(Buffer.from(x, 'base64url'));
  return { did, signer: await ed25519SignerFromJwk({ did, kid: `${did}#${didKeyFragment(did)}`, privateJwk: { kty: 'OKP', crv: 'Ed25519', x, d } }) };
};
const responsibleParty = await didKeyIdentity();
const deploymentIssuer = await didKeyIdentity();
const agent = await didKeyIdentity();
const binding = await issueAgentDeployment({ agent: agent.did, workload: WORKLOAD }, deploymentIssuer.signer);
const ofLab = (dids) => (trustDomain) => (trustDomain === TRUST_DOMAIN ? dids : undefined);
// A workload that did not verify has nothing to bind: its check is a FAIL line, not a stack.
const bound = async (workload) =>
  workload === undefined
    ? { ok: false, reason: 'no workload verified' }
    : verifyAgentDeployment(binding, {
        didResolver: createDidKeyResolver(),
        accepted: ofLab([responsibleParty.did]),
        deploymentIssuers: ofLab([deploymentIssuer.did]),
        expect: { agent: agent.did, workload, responsibleParty: responsibleParty.did },
      });
const own = await bound(first.ok ? first.identity.spiffeId : undefined);
check(
  'the agent is bound to the workload SPIRE attested, by its deployment issuer',
  own.ok ? [own.deployment.workload.id, own.deployment.issuer === deploymentIssuer.did ? 'the deployment issuer' : own.deployment.issuer] : own.reason,
  [WORKLOAD, 'the deployment issuer'],
);
const other = await heldWit('wit-svid-intruder.json');
const intruder = await verifier.verify({ wit: other.token, proof: await proofFor(other), request });
check('another workload of the same trust domain verifies as itself', intruder.ok ? intruder.identity.spiffeId : intruder.reason, `spiffe://${TRUST_DOMAIN}/workloads/intruder`);
const elsewhereBound = await bound(intruder.ok ? intruder.identity.spiffeId : undefined);
check('the agent is not bound to that workload', refusal(elsewhereBound), ['workload', 'deployment_mismatch']);

// The server rotates its authorities: the same verifier takes a WIT its next authority signed, from
// the document as it reads now, an authority the document did not hold when the run began.
execFileSync('bash', [join(here, 'up.sh'), '--rotate', out], { stdio: ['ignore', 'ignore', 'inherit'] });
const after = await heldWit('wit-svid-after.json');
const authorityOf = (token) => JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString()).kid;
const rotated = await verifier.verify({ wit: after.token, proof: await proofFor(after), request });
check(
  'a WIT issued after the authorities rotate verifies, the bundle read again',
  [rotated.ok ? rotated.identity.spiffeId : rotated.reason, firstWitAuthorities.includes(authorityOf(after.token)) ? 'an authority it held' : 'a new authority'],
  [WORKLOAD, 'a new authority'],
);

process.exit(failed === 0 ? 0 : 1);
