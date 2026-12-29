/** The example from its terminal, as a person at it meets it. Each line a case names is one README.md explains. */
import { createServer, request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ResultSchema } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryNonceCacheProvider, NodeCryptoProvider, generateIdentity } from '@kya-os/mcp';
import { createGrantAgent, type AgentRequest } from '@kya-os/mcp/agent';
import { startWalletAgent, type WalletAgent } from '../src/agent.js';
import { runTerminal, whyNot } from '../src/terminal.js';
import gateway401 from './fixtures/gateway-401.json' with { type: 'json' };
import { SHEET } from '../../../src/agent/__tests__/helpers/world.js';
import { aTerminal, aWorld, requestIn, type World } from './stand-in.js';

const closing: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  for (const close of closing.splice(0).reverse()) await close();
});

async function world(options?: Parameters<typeof aWorld>[0]): Promise<World> {
  const made = await aWorld(options);
  closing.push(() => made.server.close());
  return made;
}

async function terminal(of: World, options?: Parameters<typeof aTerminal>[1]) {
  const made = await aTerminal(of, options);
  closing.push(() => made.end());
  return made;
}

/** The wallet's page brings the code to the agent's loopback address, as a browser on this machine does. */
const bring = async (of: World, id: string): Promise<number> => {
  const code = of.wallet.approve(id);
  return (await fetch(`${of.wallet.kept.get(id)!.loopback}?request=${id}&code=${code}`)).status;
};

describe('a person approves', () => {
  it('shows the wallet\'s link once, makes the call again when the code comes, and asks no more after that', async () => {
    const here = await world();
    const at = await terminal(here);
    at.type('count_notes');
    await at.heard('count_notes answered: Notes: 0');
    at.type('add_note {"text":"hello"}');
    const link = await at.heard(SHEET);
    expect(await at.heard('needs your approval')).toBe('add_note needs your approval. The server asks for: notes:write');

    expect(await bring(here, requestIn(link))).toBe(200);
    await at.heard('You approved it. Calling add_note again, with your grant.');
    await at.heard('add_note answered: Saved. Notes: 1');
    at.type('add_note {"text":"again"}');
    await at.heard('add_note answered: Saved. Notes: 2');
    expect(here.wallet.kept.size).toBe(1);
  });

  it('takes a code typed at the terminal, and says so when it is not the one', async () => {
    const here = await world();
    const at = await terminal(here);
    at.type('add_note {"text":"hello"}');
    const id = requestIn(await at.heard(SHEET));
    at.type('AAAA AAAA');
    await at.heard('You have not approved the request yet.');
    const code = here.wallet.approve(id);
    at.type('AAAA-AAAA');
    await at.heard('The wallet says that is not the code.');
    at.type(` ${code.slice(0, 4).toLowerCase()}-${code.slice(4)} `);
    await at.heard('add_note answered: Saved. Notes: 1');
  });

  it('takes the first grant where the lines have ended, as with input that is piped in', async () => {
    const here = await world();
    const at = await terminal(here);
    at.type('add_note {"text":"hello"}');
    const id = requestIn(await at.heard(SHEET));
    at.type(undefined);
    await at.heard('Waiting for your answer to the link.');
    await bring(here, id);
    await at.heard('add_note answered: Saved. Notes: 1');
  });

  it('runs other calls while it waits, and both calls that wait for one answer', async () => {
    const here = await world();
    const at = await terminal(here);
    at.type('add_note {"text":"one"}');
    const id = requestIn(await at.heard(SHEET));
    at.type('count_notes');
    await at.heard('count_notes answered: Notes: 0');
    at.type('add_note {"text":"two"}');
    await at.heard('add_note waits for your answer to the same link.');
    await bring(here, id);
    await at.heard('add_note answered: Saved.', 2);
    at.type('count_notes');
    await at.heard('count_notes answered: Notes: 2');
    expect(here.wallet.kept.size).toBe(1);
  });

  it('waits on while the wallet cannot be reached', async () => {
    const here = await world();
    const at = await terminal(here);
    at.type('add_note {"text":"hello"}');
    const id = requestIn(await at.heard(SHEET));
    here.now.walletDown = true;
    await bring(here, id);
    at.type('count_notes');
    await at.heard('count_notes answered: Notes: 0');
    here.now.walletDown = false;
    await at.heard('add_note answered: Saved. Notes: 1');
  });

  it.each(['typed', 'brought'])('spends one try at most on a code the page has since replaced, and takes the new one %s', async (how) => {
    const here = await world();
    const at = await terminal(here);
    at.type('add_note {"text":"hello"}');
    const id = requestIn(await at.heard(SHEET));
    here.now.walletDown = true;
    await bring(here, id);
    const kept = here.wallet.kept.get(id)!;
    kept.code = 'B8N3Y7RE';
    here.now.walletDown = false;
    await vi.waitFor(() => expect(kept.wrong).toBe(1));
    await new Promise((resolve) => setTimeout(resolve, 200)); // twenty of the agent's rounds
    expect(kept).toMatchObject({ wrong: 1, state: 'approved' });
    if (how === 'typed') at.type('B8N3 Y7RE');
    else await fetch(`${kept.loopback}?request=${id}&code=${kept.code}`);
    await at.heard('add_note answered: Saved. Notes: 1');
  });
});

describe('a person allows a part of what is asked', () => {
  /** A terminal whose agent was given a grant without `notes:write`, which `add_note` needs, until the person is asked again. The library's own cases hold the agent to that. */
  async function narrowed(lines: readonly string[]) {
    const said: string[] = [];
    const asked: (boolean | undefined)[] = [];
    const agent: WalletAgent = {
      did: 'did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp',
      key: 'new',
      questions: { attach: () => undefined, answer: () => false, close: () => undefined } as unknown as WalletAgent['questions'],
      answerTo: () => Promise.reject(new Error('no link is shown')),
      close: () => Promise.resolve(),
      request: async ({ method, params }, options) => {
        if (method === 'tools/list') return { state: 'answered', result: { tools: [{ name: 'add_note' }, { name: 'count_notes' }] } };
        if (params.name !== 'add_note') return { state: 'answered', result: { content: [{ text: 'Notes: 0' }] } };
        asked.push(options?.askAgain);
        return options?.askAgain === true
          ? { state: 'answered', result: { content: [{ text: `Saved ${JSON.stringify(params.arguments)}` }] } }
          : { state: 'not-allowed', server: 'did:web:notes.example', scopes: ['notes:write'] };
      },
    };
    await runTerminal(agent, { serverUrl: 'https://notes.example/mcp', lines: (async function* () { yield* lines; })(), say: (line) => said.push(line) });
    return { said: said.slice(3), asked };
  }
  const NOT_ALLOWED = 'You did not allow notes:write, so add_note did not run. Type "ask again" to be asked for it once more.';

  it('says what they did not allow, and asks again only when they type so', async () => {
    const add = 'add_note {"text":"hello"}';
    expect(await narrowed([add, add, 'count_notes', 'ask again'])).toEqual({
      said: [NOT_ALLOWED, NOT_ALLOWED, 'count_notes answered: Notes: 0', 'add_note answered: Saved {"text":"hello"}'],
      asked: [undefined, undefined, true],
    });
  });

  it('has nothing to ask again where they left nothing out, or were asked already', async () => {
    const nothing = 'There is nothing to ask again.';
    expect((await narrowed(['ask again'])).said).toEqual([nothing]);
    expect((await narrowed(['add_note', 'ask again', 'ask again'])).said.at(-1)).toBe(nothing);
  });
});

it('takes "ask again" for no code, though its letters could be one', async () => {
  const here = await world();
  const at = await terminal(here);
  at.type('add_note {"text":"hello"}');
  const id = requestIn(await at.heard(SHEET));
  here.wallet.approve(id);
  at.type('ask again');
  await at.heard('There is nothing to ask again.');
  expect(here.wallet.kept.get(id)!.wrong).toBe(0);
  await bring(here, id);
  await at.heard('add_note answered: Saved. Notes: 1');
});

describe('nothing comes of it', () => {
  it.each([
    ['declined', 'You declined the request. add_note did not run. Type the line again for a new link.'],
    ['expired', /^Nobody approved the request by .+\. add_note did not run\. Type the line again for a new link\.$/],
    ['ended', 'The wallet closed the request, as it does after a few wrong codes. add_note did not run. Type the line again for a new link.'],
  ] as const)('says why when the request is %s, and asks anew for the same line', async (state, why) => {
    const here = await world();
    const at = await terminal(here);
    at.type('add_note {"text":"hello"}');
    here.wallet.end(requestIn(await at.heard(SHEET)), state);
    expect(await at.heard('did not run')).toMatch(why);
    at.type('add_note {"text":"hello"}');
    await at.heard(SHEET, 2);
    expect(here.wallet.kept.size).toBe(2);
  });

  it('says that the server refused a grant the person stopped, and asks anew when it refuses again', async () => {
    const here = await world();
    const at = await terminal(here);
    at.type('add_note {"text":"hello"}');
    await bring(here, requestIn(await at.heard(SHEET)));
    await at.heard('Saved. Notes: 1');
    here.now.stopped = [7];
    at.type('add_note {"text":"again"}');
    expect(await at.heard('The server refused the grant')).toMatch(/^The server refused the grant, so add_note did not run: .*revoked/);
    at.type('add_note {"text":"again"}');
    await at.heard(SHEET, 2);
  });

  it('says that the server could not check a grant, keeps it, and asks nobody', async () => {
    const here = await world();
    const at = await terminal(here);
    at.type('add_note {"text":"hello"}');
    await bring(here, requestIn(await at.heard(SHEET)));
    await at.heard('Saved. Notes: 1');
    here.now.listDown = true;
    for (const times of [1, 2, 3]) {
      at.type('add_note {"text":"again"}');
      expect(await at.heard('The server could not check the call just now', times)).toMatch(/so add_note did not run: .*could not be read or checked/);
      await at.heard('Any grant you gave is kept. Type the line again in a moment.', times);
    }
    here.now.listDown = false;
    at.type('add_note {"text":"again"}');
    await at.heard('Saved. Notes: 2');
    expect(at.said.filter((line) => line.includes('may have been stopped'))).toEqual([]);
    expect(here.wallet.kept.size).toBe(1);
  });

  it('says the same to a person who gave no grant yet, and shows them no link, while the server cannot look up proofs', async () => {
    const here = await world();
    const at = await terminal(here);
    const down = vi.spyOn(MemoryNonceCacheProvider.prototype, 'consume').mockRejectedValue(new Error('connect ECONNREFUSED 10.1.2.3:6379'));
    try {
      at.type('add_note {"text":"hello"}');
      await at.heard("The server could not check the call just now, so add_note did not run: The request proof could not be checked; the verifier's log says why");
      await at.heard('Any grant you gave is kept. Type the line again in a moment.');
    } finally {
      down.mockRestore();
    }
    const said = at.said.join('\n');
    expect(said).not.toContain(SHEET);
    expect(said).not.toMatch(/ECONNREFUSED|"error"/);
    at.type('add_note {"text":"hello"}');
    await at.heard(SHEET);
  });

  describe('a grant of another issuer than the first', () => {
    /** The person has the grant stopped, and the wallet then gives the next one as another person. Returns the terminal, with the question asked. */
    async function askedAbout(here: World) {
      const at = await terminal(here);
      at.type('add_note {"text":"hello"}');
      await bring(here, requestIn(await at.heard(SHEET)));
      await at.heard('Saved. Notes: 1');
      expect(await at.heard('The grant is issued as')).toContain('issued as did:web:person.example, by did:web:wallet.example');
      here.now.stopped = [7];
      at.type('add_note {"text":"again"}');
      await at.heard('The server refused the grant');
      at.type('add_note {"text":"again"}');
      const link = await at.heard(SHEET, 2);
      here.now.stopped = [];
      here.wallet.issuer = () => here.other;
      await bring(here, requestIn(link));
      await at.heard('This agent first took a grant issued as did:web:person.example.');
      return at;
    }

    it('names both DIDs, the wallet and the server, and takes the grant on a yes only', async () => {
      const here = await world();
      const at = await askedAbout(here);
      const question = at.said.find((line) => line.startsWith('This agent first took'))!;
      expect(question).toContain('A new grant is issued as did:web:other-person.example, by did:web:wallet.example, for did:web:localhost');
      expect(at.said.at(-1)).toMatch(/Anything else is no\.$/);
      at.type('yes');
      await at.heard('add_note answered: Saved. Notes: 2');
    });

    it('is answered by a person who typed the code, and not made to wait for the time to run out', async () => {
      const here = await world();
      const at = await terminal(here);
      at.type('add_note {"text":"hello"}');
      here.wallet.approve(requestIn(await at.heard(SHEET)));
      at.type('K7M2X9QD');
      await at.heard('Saved. Notes: 1');
      here.now.stopped = [7];
      at.type('add_note {"text":"again"}');
      await at.heard('The server refused the grant');
      at.type('add_note {"text":"again"}');
      const link = await at.heard(SHEET, 2);
      here.now.stopped = [];
      here.wallet.issuer = () => here.other;
      here.wallet.approve(requestIn(link));
      at.type('K7M2X9QD');
      await at.heard('This agent first took a grant issued as did:web:person.example.');
      at.type('yes');
      await at.heard('add_note answered: Saved. Notes: 2');
    });

    it('reads the line that answers the question even where another call was typed at once after the code', async () => {
      const here = await world();
      const at = await terminal(here);
      at.type('add_note {"text":"hello"}');
      here.wallet.approve(requestIn(await at.heard(SHEET)));
      at.type('K7M2X9QD');
      await at.heard('Saved. Notes: 1');
      here.now.stopped = [7];
      at.type('add_note {"text":"again"}');
      await at.heard('The server refused the grant');
      at.type('add_note {"text":"again"}');
      const link = await at.heard(SHEET, 2);
      here.now.stopped = [];
      here.wallet.issuer = () => here.other;
      here.wallet.approve(requestIn(link));
      at.type('K7M2X9QD');
      at.type('add_note {"text":"three"}');
      await at.heard('This agent first took a grant issued as did:web:person.example.');
      at.type('yes');
      await at.heard('add_note answered: Saved. Notes: 2');
      await at.heard('add_note answered: Saved. Notes: 3');
    });

    it('says no at once where the lines end straight after the code, and does not show a question nobody can answer', async () => {
      const here = await world();
      const at = await terminal(here);
      at.type('add_note {"text":"hello"}');
      here.wallet.approve(requestIn(await at.heard(SHEET)));
      at.type('K7M2X9QD');
      await at.heard('Saved. Notes: 1');
      here.now.stopped = [7];
      at.type('add_note {"text":"again"}');
      await at.heard('The server refused the grant');
      at.type('add_note {"text":"again"}');
      const link = await at.heard(SHEET, 2);
      here.now.stopped = [];
      here.wallet.issuer = () => here.other;
      here.wallet.approve(requestIn(link));
      at.type('K7M2X9QD');
      at.type(undefined);
      await at.heard('was not accepted');
      expect(at.said.join('\n')).not.toContain('This agent first took a grant');
      expect(at.said.join('\n')).not.toContain('Saved. Notes: 2');
    });

    it('does not take it on a no, or on any other word, and says what to do', async () => {
      for (const answer of ['no', 'maybe', 'y', 'y e s']) {
        const here = await world();
        const at = await askedAbout(here);
        at.type(answer);
        expect(await at.heard('was not accepted')).toContain('add_note did not run. The grant is of the issuer did:web:other-person.example');
        await at.heard('type the line again for a new link and answer yes when asked');
        expect(at.said.join('\n')).not.toContain('Saved. Notes: 2');
      }
    });
  });

  it('goes to no wallet but its own, where the server lists another', async () => {
    const here = await world({ wallets: ['did:web:other-wallet.example'] });
    const at = await terminal(here);
    at.type('add_note {"text":"hello"}');
    await at.heard('takes grants of no wallet this agent may go to.');
    await at.heard('This agent goes only to the wallet that src/wallet.ts names.');
    expect(here.wallet.kept.size).toBe(0);
  });

  it('names the wallet when it cannot be reached', async () => {
    const here = await world();
    here.now.walletDown = true;
    const at = await terminal(here);
    at.type('add_note {"text":"hello"}');
    expect(await at.heard('could not be reached')).toBe('add_note did not run. The wallet "did:web:wallet.example" cannot be asked: it could not be reached.');
    await at.heard('Type the line again in a moment.');
  });
});

describe('what is typed', () => {
  it('names the tools for a name the server has not, and shows how arguments are typed', async () => {
    const here = await world();
    const at = await terminal(here);
    expect(await at.heard('has these tools')).toBe(`The server at ${here.server.url} has these tools: count_notes, add_note.`);
    at.type('note hello');
    await at.heard('The server has no tool "note". Its tools: count_notes, add_note');
    at.type('add_note hello');
    await at.heard('add_note was not called: what follows its name is not a JSON object. Type it like this: add_note {"text":"hello"}');
    at.type('add_note {}');
    await at.heard('add_note answered with an error: ');
  });
});

describe('the server', () => {
  it('is refused at any address but the one its DID names, and nobody is asked', async () => {
    const here = await world();
    const at = await terminal(here, { serverUrl: here.server.url.replace('localhost', '127.0.0.1') });
    at.type('add_note {"text":"hello"}');
    await at.heard(`The server says it is "${here.server.did}"`);
    await at.heard('You were asked for nothing. Check the address you gave the agent.');
    expect(here.wallet.kept.size).toBe(0);
  });

  it('is missed by name when it does not run, and when the address is no MCP server', async () => {
    const here = await world();
    const gone = await aWorld();
    await gone.server.close();
    const said = async (serverUrl: string): Promise<string[]> =>
      startWalletAgent({ serverUrl, wallet: 'did:web:wallet.example' }).then(() => ['started'], (error: unknown) => whyNot(error, 'the agent', serverUrl));
    expect(await said(gone.server.url)).toEqual([
      `No server answers at ${gone.server.url}.`,
      "Check the address. The example's own server is started in another terminal, with: npm run example:wallet-agent:server",
    ]);
    const elsewhere = here.server.url.replace('/mcp', '/notes');
    expect((await said(elsewhere)).join('\n')).toContain(`Call this server at ${here.server.url}`);
  });

  it('runs a call once, whichever connection a copy of it comes by', async () => {
    const here = await world();
    const sent: AgentRequest[] = [];
    const connected = async () => {
      const client = new Client({ name: 'case', version: '1.0.0' });
      await client.connect(new StreamableHTTPClientTransport(new URL(here.server.url)));
      closing.push(() => client.close());
      return client;
    };
    const [first, second] = [await connected(), await connected()];
    const crypto = new NodeCryptoProvider();
    const agent = createGrantAgent({
      identity: await generateIdentity(crypto), crypto, serverUrl: here.server.url, fetchProvider: here.network,
      send: (request) => { sent.push(request); return first.request(request, ResultSchema); },
    });
    const call = { method: 'tools/call', params: { name: 'add_note', arguments: { text: 'hello' } } };
    const asked = await agent.request(call);
    if (asked.state !== 'approval-needed') throw new Error(JSON.stringify(asked));
    await asked.approval.collect(here.wallet.approve(asked.approval.id));
    expect(await agent.request(call)).toMatchObject({ state: 'answered', result: { content: [{ text: 'Saved. Notes: 1' }] } });

    const copy = await second.request(sent.at(-1)!, ResultSchema);
    expect(copy).toMatchObject({ isError: true });
    expect(JSON.stringify(copy)).toContain('holder_binding_failed');
    expect(await second.request({ method: 'tools/call', params: { name: 'count_notes', arguments: {} } }, ResultSchema)).toMatchObject({ content: [{ text: 'Notes: 1' }] });
  });

  it('is the server of the public address it is given, however that is written', async () => {
    for (const origin of ['https://notes.example.com', 'https://notes.example.com/', 'https://notes.example.com/mcp']) {
      const { server } = await world({ origin });
      expect([server.did, server.url]).toEqual(['did:web:notes.example.com', 'https://notes.example.com/mcp']);
      const document = await (await fetch(`http://localhost:${server.port}/.well-known/did.json`)).json();
      expect(document).toMatchObject({ id: 'did:web:notes.example.com', assertionMethod: ['did:web:notes.example.com#key-1'] });
    }
  });

  it('lets no page in a browser call it', async () => {
    const here = await world();
    const answer = await fetch(here.server.url, {
      method: 'POST',
      headers: { origin: 'https://page.example', 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'count_notes', arguments: {} } }),
    });
    expect(answer.status).toBe(403);
  });
});

/**
 * A notes server behind a gateway, which answers a call of `add_note` that carries no proof with HTTP
 * 401, in the words of a gateway that does so: fixtures/gateway-401.json was recorded from its code,
 * and only the call's id and the server's DID are put in place of the recorded ones.
 */
async function behindGateway(): Promise<World> {
  const http = createServer(async (asked, answer) => {
    const parts: Buffer[] = [];
    for await (const part of asked) parts.push(part as Buffer);
    const text = Buffer.concat(parts).toString('utf8');
    const { id, method, params } = (text === '' ? {} : JSON.parse(text)) as { id?: number; method?: string; params?: { name?: string; _meta?: object } };
    if (method === 'tools/call' && params?.name === 'add_note' && !('org.kya-os/holder-proof' in (params._meta ?? {}))) {
      const body = structuredClone(gateway401.body);
      body.id = id!;
      body.error.data.needs_authorization.audience = here.server.did;
      refused += 1;
      answer.writeHead(gateway401.status, gateway401.headers).end(JSON.stringify(body));
      return;
    }
    const passed = httpRequest({ port: here.server.port, host: '127.0.0.1', path: asked.url, method: asked.method, headers: asked.headers }, (given) => {
      answer.writeHead(given.statusCode!, given.headers);
      given.pipe(answer);
    });
    passed.end(text);
  });
  await new Promise<void>((resolve) => http.listen(0, '127.0.0.1', resolve));
  closing.push(() => new Promise((resolve) => { http.close(resolve); http.closeAllConnections(); }));
  const here = await world({ origin: `http://localhost:${(http.address() as AddressInfo).port}` });
  return here;
}
/** How many calls the gateway answered with its 401. */
let refused = 0;

it('reads what a gateway needs from its HTTP 401, and has the person asked all the same', async () => {
  const here = await behindGateway();
  const at = await terminal(here);
  at.type('add_note {"text":"hello"}');
  await bring(here, requestIn(await at.heard(SHEET)));
  await at.heard('add_note answered: Saved. Notes: 1');
  expect(refused).toBe(1);
});
