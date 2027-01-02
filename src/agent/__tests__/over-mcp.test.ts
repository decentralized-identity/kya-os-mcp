/**
 * The same path over MCP itself: the MCP SDK's client and server, a server made with `withKyaOs` as
 * the README shows it, and an agent whose `send` is the client's own `request`. The server is told
 * which wallet it takes grants of and nothing more: it reads the wallet's and the person's documents
 * and the wallet's status list from a network that stands in for theirs.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { CallToolRequestSchema, McpError, ResultSchema } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { readGrantRequest } from '../../delegation/grant-request.js';
import { generateRequestProof } from '../../delegation/holder-binding.js';
import { logger } from '../../logging/index.js';
import { KYA_OS_HOLDER_PROOF_META_KEY } from '../../middleware/request-meta.js';
import { toMcpToolCallback } from '../../middleware/mcp-tool-callback.js';
import { withKyaOs } from '../../middleware/with-kya-os-server.js';
import { signedStatusList } from '../../__tests__/utils/adopter-issuers.js';
import { AnsweringFetchProvider } from '../../__tests__/utils/adopter-providers.js';
import { ed25519SignerFromJwk } from '../../card/index.js';
import { checkedPerson, makeShowing } from '../../checked-person/index.js';
import { checkedIdentity, checkedPersonAt, ISSUER, issuerAt } from '../../checked-person/__tests__/helpers/showings.js';
import type { DIDDocument } from '../../delegation/vc-verifier.types.js';
import { entryOn, listSignerService } from '../../middleware/__tests__/helpers/entry-notes.js';
import { createGrantAgent } from '../grant-agent.js';
import { openLoopback } from '../loopback.js';
import { aWorld, callOf, LIST, PERSON, SHEET, SHOP, SHOP_URL, statusListOf, WALLET, WALLET_SERVICE, type World } from './helpers/world.js';

afterEach(() => { vi.restoreAllMocks(); });

/** The network the server reads: each party's DID document at its own host, and the wallet's list as `list` gives it each time. */
const networkOf = (world: World, list: () => Promise<Response>) =>
  new AnsweringFetchProvider(async (url) => {
    if (url === LIST) return list();
    const host = /^https:\/\/([a-z.]+)\/\.well-known\/did\.json$/.exec(url)?.[1];
    const document = world.documents.get(`did:web:${host}`);
    return document === undefined ? new Response('not found', { status: 404 }) : Response.json(document);
  });

it('has the person asked, takes the code at the loopback address, and runs the call until the person stops the grant', async () => {
  const world = await aWorld();
  let list = async (): Promise<Response> => Response.json(await statusListOf(world.wallet.wallet, []));
  const server = new McpServer({ name: 'notes', version: '1.0.0' });
  const kyaos = await withKyaOs(server, {
    crypto: world.crypto,
    identity: world.shopKey,
    delegation: { trustedRootWallets: [WALLET], fetchProvider: networkOf(world, () => list()) },
  });
  const notes: string[] = [];
  server.registerTool(
    'save_note',
    { inputSchema: { text: z.string() } },
    toMcpToolCallback(kyaos.wrapWithDelegation('save_note', { scopeId: 'notes:write' }, async ({ text }) => {
      notes.push(String(text));
      return { content: [{ type: 'text', text: 'Saved.' }] };
    })),
  );
  const client = new Client({ name: 'agent', version: '1.0.0' });
  const [near, far] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(far), client.connect(near)]);

  const loopback = await openLoopback();
  try {
    const agent = createGrantAgent({
      identity: world.agent,
      crypto: world.crypto,
      serverUrl: SHOP_URL,
      name: 'Notes helper',
      loopback: loopback.address,
      fetchProvider: world.network,
      send: (request) => client.request(request, ResultSchema),
    });
    const asked = await agent.request(callOf('save_note'));
    if (asked.state !== 'approval-needed') throw new Error(`no approval is asked for: ${JSON.stringify(asked)}`);
    const { approval } = asked;
    expect(approval.url).toMatch(`${SHEET}#`);

    const back = loopback.codeFor(approval.id);
    const code = world.wallet.approve(approval.id);
    await fetch(`${world.wallet.only.loopback}?request=${approval.id}&code=${code}`);
    expect(await approval.collect(await back)).toEqual({ state: 'held' });

    expect(await agent.request(callOf('save_note'))).toMatchObject({ state: 'answered', result: { content: [{ type: 'text', text: 'Saved.' }] } });
    const unread = async () => new Response('down', { status: 503 });
    const forged = async () => {
      const { credentialSubject, ...signed } = await statusListOf(world.wallet.wallet, [7]);
      return Response.json({ ...signed, credentialSubject: { ...credentialSubject, encodedList: (await statusListOf(world.wallet.wallet, [])).credentialSubject.encodedList } });
    };
    const clear = list;
    const said: unknown[] = [];
    for (const now of [unread, clear, forged, clear, async () => Response.json(await statusListOf(world.wallet.wallet, [7]))]) {
      list = now;
      const outcome = await agent.request(callOf('save_note'));
      said.push(outcome.state === 'refused' ? outcome.error : outcome.state);
    }
    expect(said).toEqual(['delegation_invalid', 'answered', 'delegation_invalid', 'answered', 'delegation_invalid']);
    expect(notes).toEqual(['hello', 'hello', 'hello']);
  } finally {
    await loopback.close();
    await client.close();
  }
});

it('runs a tool for checked people with what the person showed, until the issuer withdraws the check', async () => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  const CHECK_LIST = 'https://checks.example/status/1';
  const world = await aWorld();
  const { presentation, document } = await checkedPersonAt(PERSON, world.person.key);
  const { issuer, document: issuerDocument } = issuerAt();
  world.documents.set(PERSON, { ...document, service: [listSignerService(WALLET)] } as DIDDocument);
  world.documents.set(ISSUER, issuerDocument);
  const { serviceEndpoint } = WALLET_SERVICE;
  world.documents.set(WALLET, { ...world.documents.get(WALLET), service: [{ ...WALLET_SERVICE, serviceEndpoint: { ...serviceEndpoint, attestations: ['KYCCredential'] } }] } as DIDDocument);
  const checked = checkedIdentity(issuer, PERSON, { members: { validFrom: '2026-11-03T09:12:44Z', credentialStatus: entryOn(CHECK_LIST) } });
  world.wallet.showing = (request, grant) => makeShowing({ request, grant, person: { did: PERSON, privateKey: presentation.privateKey }, credentials: { KYCCredential: checked } });

  let withdrawn: number[] = [];
  const grants = networkOf(world, async () => Response.json(await statusListOf(world.wallet.wallet, [])));
  const issuerSigner = { did: ISSUER, signer: await ed25519SignerFromJwk({ did: ISSUER, kid: issuer.method, privateJwk: issuer.privateJwk }) };
  const fetchProvider = new AnsweringFetchProvider(async (url) => (url === CHECK_LIST ? Response.json(await signedStatusList(issuerSigner, url, withdrawn)) : grants.fetch(url)));
  const server = new McpServer({ name: 'pharmacy', version: '1.0.0' });
  const kyaos = await withKyaOs(server, { crypto: world.crypto, identity: world.shopKey, delegation: { trustedRootWallets: [WALLET], fetchProvider } });
  const told: unknown[] = [];
  server.registerTool(
    'order_medicine',
    { inputSchema: { text: z.string() } },
    toMcpToolCallback(kyaos.wrapWithDelegation('order_medicine', {
      scopeId: 'medicine:order', attestations: checkedPerson({ issuers: [ISSUER], minLevel: 'IAL2', purpose: 'We sell this medicine to checked people only.' }),
    }, async (_args, _session, context) => {
      told.push(context?.principal?.attestations);
      return { content: [{ type: 'text', text: 'Ordered.' }] };
    })),
  );
  const client = new Client({ name: 'agent', version: '1.0.0' });
  const [near, far] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(far), client.connect(near)]);
  try {
    const agent = createGrantAgent({ identity: world.agent, crypto: world.crypto, serverUrl: SHOP_URL, fetchProvider: world.network, send: (request) => client.request(request, ResultSchema) });
    const asked = await agent.request(callOf('order_medicine'));
    if (asked.state !== 'approval-needed') throw new Error(`no approval is asked for: ${JSON.stringify(asked)}`);
    expect(await asked.approval.collect(world.wallet.approve(asked.approval.id))).toEqual({ state: 'held' });
    expect((await agent.request(callOf('order_medicine'))).state).toBe('answered');
    withdrawn = [7];
    expect(await agent.request(callOf('order_medicine'))).toMatchObject({ state: 'refused', error: 'attestation_required' });
    expect(told).toEqual([[{ type: 'KYCCredential', issuer: ISSUER, level: 'IAL2', issued: '2026-11-03T09:12:44.000Z' }]]);
  } finally {
    await client.close();
  }
});

it.each(['in a result', 'as a JSON-RPC error'])('gives a plain client the request the server signed %s, and says that the grant it kept could not be checked', async (how) => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  const world = await aWorld({ holderBinding: 'enforce' });
  // Another run of the agent was given a grant and used it, so the server keeps it.
  const before = world.agentWith();
  const asked = await before.request(callOf('save_note'));
  if (asked.state !== 'approval-needed') throw new Error(`no approval is asked for: ${JSON.stringify(asked)}`);
  await asked.approval.collect(world.wallet.approve(asked.approval.id));
  expect((await before.request(callOf('save_note'))).state).toBe('answered');
  world.list.state = 'down';

  // A server that refuses a call in its transport, as a gateway does, puts the answer in the error's data.
  const server = new Server({ name: 'notes', version: '1.0.0' }, { capabilities: { tools: {} } });
  server.setRequestHandler(CallToolRequestSchema, async ({ method, params }) => {
    const result = await world.shop({ method, params: { ...params } });
    if (how === 'in a result') return { content: result.content.map(({ text }) => ({ type: 'text' as const, text })) };
    throw new McpError(-32001, 'authorization required', { needs_authorization: JSON.parse(result.content[0]!.text) });
  });
  const client = new Client({ name: 'plain', version: '1.0.0' });
  const [near, far] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(far), client.connect(near)]);
  try {
    const args = { text: 'hello' };
    const proof = await generateRequestProof({ identity: world.agent, crypto: world.crypto, toolName: 'save_note', args, audience: SHOP, delegation: 'none' });
    const params = { name: 'save_note', arguments: args, _meta: { [KYA_OS_HOLDER_PROOF_META_KEY]: proof } };
    const answer = await client.callTool(params).then(
      ({ content }) => JSON.parse((content as { text: string }[])[0]!.text) as Record<string, unknown>,
      (error: McpError) => (error.data as { needs_authorization: Record<string, unknown> }).needs_authorization,
    );
    expect(answer).toMatchObject({
      error: 'needs_authorization', audience: SHOP, wallets: [WALLET], scopes: ['notes:write'],
      unchecked: true, reason: expect.stringMatching(/could not be read or checked; the verifier's log says why$/),
    });
    expect(readGrantRequest(answer.signedRequest)).toMatchObject({ iss: SHOP, sub: world.agent.did, aud: [WALLET], scopes: ['notes:write'] });
  } finally {
    await client.close();
  }
});
