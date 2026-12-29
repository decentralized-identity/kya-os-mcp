/** What the agent keeps from one start to the next, and where: the operating system's keystore, for which the cases have one in memory. */
import { readFileSync, readdirSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import { SHEET, WALLET } from '../../../src/agent/__tests__/helpers/world.js';
import { startWalletAgent } from '../src/agent.js';
import { forget, type Keystore } from '../src/keystore.js';
import { whyNot } from '../src/terminal.js';
import { aKeystore, aTerminal, aWorld, requestIn, type World } from './stand-in.js';

const closing: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  for (const close of closing.splice(0).reverse()) await close();
});

async function world(): Promise<World> {
  const made = await aWorld();
  closing.push(() => made.server.close());
  return made;
}

/** One run of the agent on `keystore`, from its start to its stop. */
async function run<T>(of: World, keystore: Keystore, during: (at: Awaited<ReturnType<typeof aTerminal>>) => Promise<T>): Promise<T> {
  const at = await aTerminal(of, { keystore });
  try {
    return await during(at);
  } finally {
    await at.end();
  }
}

/** Types a call that needs a grant, and has the person approve it. */
async function approved(of: World, at: Awaited<ReturnType<typeof aTerminal>>): Promise<void> {
  at.type('add_note {"text":"hello"}');
  const id = requestIn(await at.heard(SHEET));
  const code = of.wallet.approve(id);
  await fetch(`${of.wallet.kept.get(id)!.loopback}?request=${id}&code=${code}`);
  await at.heard('add_note answered: Saved.');
}

/** A keystore that refuses every use, as a computer without one does. */
const noKeystore: Keystore = () => {
  const refuse = (): Promise<never> => Promise.reject(new Error('No keystore'));
  return { getPassword: refuse, setPassword: refuse, deleteCredential: refuse };
};

describe('an agent that starts again', () => {
  it('is the same agent, and says that its key is in the keystore', async () => {
    const here = await world();
    const keystore = aKeystore();
    const first = await run(here, keystore, async (at) => ({ did: at.agent.did, line: await at.heard('Your agent is') }));
    const second = await run(here, keystore, async (at) => ({ did: at.agent.did, line: await at.heard('Your agent is') }));
    expect(second.did).toBe(first.did);
    expect(first.line).toBe(`Your agent is ${first.did}. Its key is new, and is kept in this computer's keystore.`);
    expect(second.line).toBe(`Your agent is ${first.did}, the same as last time. Its key is in this computer's keystore.`);
  });

  it('holds the grant it had, so the person is not asked again', async () => {
    const here = await world();
    const keystore = aKeystore();
    await run(here, keystore, (at) => approved(here, at));
    await run(here, keystore, async (at) => {
      at.type('add_note {"text":"again"}');
      expect(await at.heard('add_note answered')).toBe('add_note answered: Saved. Notes: 2');
    });
    expect(here.wallet.kept.size).toBe(1);
  });

  it('knows what the person did not allow, and asks for it again only on their word', async () => {
    const here = await world();
    const keystore = aKeystore();
    await run(here, keystore, (at) => approved(here, at));
    // The grant as it is kept where the person left `notes:write` out of a request for two scopes.
    const parts = [...keystore.entries.keys()].filter((name) => name.startsWith('grants')).sort();
    const kept = JSON.parse(parts.map((name) => keystore.entries.get(name)).join('')) as { grants: Record<string, unknown>[] };
    Object.assign(kept.grants[0]!, { scopes: ['notes:read'], notAllowed: ['notes:write'] });
    for (const name of parts) keystore.entries.delete(name);
    keystore.entries.set('grants 1', JSON.stringify(kept));

    await run(here, keystore, async (at) => {
      at.type('add_note {"text":"again"}');
      await at.heard('You did not allow notes:write, so add_note did not run.');
      at.type('ask again');
      await at.heard(SHEET);
    });
  });

  it('still asks about a grant of another person than the first', async () => {
    const here = await world();
    const keystore = aKeystore();
    await run(here, keystore, (at) => approved(here, at));
    // The person stops the grant between the two starts, and someone else answers the next request.
    here.now.stopped = [7];
    here.wallet.issuer = () => here.other;
    await run(here, keystore, async (at) => {
      for (const times of [1, 2]) {
        at.type('add_note {"text":"again"}');
        if (times === 1) await at.heard('The server refused the grant');
      }
      const id = requestIn(await at.heard(SHEET));
      here.now.stopped = [];
      const code = here.wallet.approve(id);
      void fetch(`${here.wallet.kept.get(id)!.loopback}?request=${id}&code=${code}`);
      await at.heard('Type yes to take it.');
      at.type('no');
      await at.heard('was not accepted');
    });
  });

  it('asks the person again when the grants it kept are cut short or are another agent\'s', async () => {
    const here = await world();
    const keystore = aKeystore();
    await run(here, keystore, (at) => approved(here, at));
    const last = [...keystore.entries.keys()].filter((name) => name.startsWith('grants')).at(-1)!;
    keystore.entries.delete(last);
    await run(here, keystore, async (at) => {
      at.type('add_note {"text":"again"}');
      await at.heard(SHEET);
    });

    const other = aKeystore();
    await run(here, other, (at) => approved(here, at));
    const mixed = aKeystore(new Map([...other.entries].map(([name, text]) => [name, name === 'key' ? keystore.entries.get('key')! : text])));
    await run(here, mixed, async (at) => {
      at.type('add_note {"text":"again"}');
      await at.heard(SHEET);
    });
  });

  it('does not start on an entry that is no key of its own, and says how to delete it', async () => {
    const here = await world();
    for (const text of ['not JSON', '{"did":"did:key:z6Mk"}']) {
      const failed: unknown = await aTerminal(here, { keystore: aKeystore(new Map([['key', text]])) }).then(() => undefined, (error: unknown) => error);
      expect(whyNot(failed, 'the agent', here.server.url)).toEqual([
        'The entry "key" of "KYA-OS wallet agent example" in this computer\'s keystore is not an agent\'s key.',
        'Delete it with: npm run example:wallet-agent -- --forget. The next start then makes a new agent.',
      ]);
    }
  });

  it('is a new agent once it has forgotten its key and its grants', async () => {
    const here = await world();
    const keystore = aKeystore();
    const first = await run(here, keystore, async (at) => (await approved(here, at), at.agent.did));
    await forget(keystore);
    expect(keystore.entries.size).toBe(0);
    expect(await run(here, keystore, async (at) => at.agent.did)).not.toBe(first);
  });
});

describe('the agent\'s key', () => {
  it('is in one entry of the keystore, and in nothing the agent says', async () => {
    const here = await world();
    const keystore = aKeystore();
    const said = await run(here, keystore, async (at) => (await approved(here, at), at.said));
    const { privateKey, did } = JSON.parse(keystore.entries.get('key')!) as { privateKey: string; did: string };
    expect(Buffer.from(privateKey, 'base64').length).toBeGreaterThanOrEqual(32);
    expect(did).toMatch(/^did:key:z6Mk/);
    expect([...keystore.entries].filter(([, text]) => text.includes(privateKey)).map(([name]) => name)).toEqual(['key']);
    expect(said.join('\n')).not.toContain(privateKey);
  });

  it('stays in memory where the computer has no keystore, and the agent says so', async () => {
    const here = await world();
    await run(here, noKeystore, async (at) => {
      expect(await at.heard('Your agent is')).toBe(`Your agent is ${at.agent.did}. This computer has no keystore the agent can use, so its key is gone when you stop it.`);
      await approved(here, at);
    });
  });

  it('is in memory alone for an agent that is given no keystore, so nothing is kept that nobody asked to keep', async () => {
    const here = await world();
    const agent = await startWalletAgent({ serverUrl: here.server.url, wallet: WALLET, fetchProvider: here.network });
    closing.push(() => agent.close());
    expect(agent.key).toBe('in memory');
  });

  it('has no other place to go: the example opens no file and reads no environment variable', () => {
    const sources = readdirSync(new URL('../src/', import.meta.url)).map((name) => [name, readFileSync(new URL(`../src/${name}`, import.meta.url), 'utf8')] as const);
    expect(sources.filter(([, text]) => /node:fs|process\.env/.test(text)).map(([name]) => name)).toEqual([]);
  });
});

it('writes no grants before it holds one, and each change once', async () => {
  const here = await world();
  const keystore = aKeystore();
  const written: string[] = [];
  const watched: Keystore = (name) => ({ ...keystore(name), setPassword: async (text) => (written.push(name), keystore(name).setPassword(text)) });
  await run(here, watched, async (at) => {
    at.type('count_notes');
    await at.heard('count_notes answered');
    expect(written).toEqual(['key']);
    await approved(here, at);
    at.type('add_note {"text":"again"}');
    await at.heard('Saved. Notes: 2');
  });
  expect(new Set(written).size).toBe(written.length);
});

it('keeps each entry short enough for Windows, which takes 2,560 bytes at two a character', async () => {
  const here = await world();
  const keystore = aKeystore();
  await run(here, keystore, (at) => approved(here, at));
  expect([...keystore.entries.keys()].filter((name) => name.startsWith('grants')).length).toBeGreaterThan(1);
  for (const [name, text] of keystore.entries) expect(text.length, name).toBeLessThanOrEqual(1_280);
});
