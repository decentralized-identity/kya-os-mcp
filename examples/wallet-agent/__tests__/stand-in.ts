/**
 * What the cases run the example against: the example's own server, over HTTP on this machine, and the
 * example's own agent and terminal, with a wallet and its person standing in for a real one. The
 * wallet checks each request and proof it is sent, and its grants, notes and status list are real
 * (src/agent/__tests__/helpers/world.ts). Its hosts are public names that nothing else answers for.
 */
import { expect, vi } from 'vitest';
import { FetchProvider } from '@kya-os/mcp';
import { LIST, OTHER_PERSON, PERSON, WALLET, WALLET_SERVICE, WalletServer, statusListOf } from '../../../src/agent/__tests__/helpers/world.js';
import { listSignerService, personAt, walletAt } from '../../../src/middleware/__tests__/helpers/entry-notes.js';
import { startWalletAgent } from '../src/agent.js';
import type { Keystore } from '../src/keystore.js';
import { startNotesServer } from '../src/server.js';
import { runTerminal } from '../src/terminal.js';

type Document = Record<string, unknown>;

/** How long a case waits for a line. It is under a case's own limit, so one that never comes fails with what was said instead. */
const HEARD_WITHIN_MS = 4_000;
vi.setConfig({ testTimeout: 20_000 });

/** A wallet, its person, the notes server that takes that wallet's grants, and the network between them. */
export async function aWorld({ wallets = [WALLET], origin }: { wallets?: readonly string[]; origin?: string } = {}) {
  const [wallet, person, other] = await Promise.all([walletAt(WALLET), personAt(PERSON), personAt(OTHER_PERSON)]);
  const documents = new Map<string, Document>([
    ['https://wallet.example/.well-known/did.json', { ...wallet.document, service: [WALLET_SERVICE] }],
    ['https://person.example/.well-known/did.json', { ...person.document([listSignerService(WALLET)]) }],
    ['https://other-person.example/.well-known/did.json', { ...other.document([listSignerService(WALLET)]) }],
  ]);
  /** What a case changes: the entries of the wallet's list that are stopped, and whether the list and the wallet can be reached. */
  const now = { stopped: [] as number[], listDown: false, walletDown: false };

  class Network extends FetchProvider {
    async resolveDID(did: string) {
      return (documents.get(`https://${did.replace('did:web:', '')}/.well-known/did.json`) ?? null) as never;
    }
    async fetchStatusList(): Promise<null> { return null; }
    async fetchDelegationChain(): Promise<never[]> { return []; }
    async fetch(url: string, options: RequestInit = {}): Promise<Response> {
      if (url.startsWith('http://localhost:')) return fetch(url, options);
      if (url === LIST && now.listDown) return new Response('busy', { status: 503 });
      if (url === LIST) return Response.json(await statusListOf(wallet, now.stopped));
      if (documents.has(url)) return Response.json(documents.get(url));
      if (now.walletDown) throw new TypeError('fetch failed');
      return walletServer.take(url, JSON.parse(String(options.body)) as Document);
    }
  }
  const network = new Network();
  const server = await startNotesServer({ wallets, port: 0, origin, fetchProvider: network });
  const serverDocument = (await (await fetch(`http://localhost:${server.port}/.well-known/did.json`)).json()) as never;
  const walletServer = new WalletServer(wallet, person, () => serverDocument);

  return { network, server, wallet: walletServer, now, other };
}

export type World = Awaited<ReturnType<typeof aWorld>>;

/** A keystore in memory, for the operating system's: `entries` is all it holds, by name. */
export function aKeystore(entries = new Map<string, string>()): Keystore & { readonly entries: Map<string, string> } {
  const keystore: Keystore = (name) => ({
    getPassword: async () => entries.get(name) ?? null,
    setPassword: async (text) => void entries.set(name, text),
    deleteCredential: async () => entries.delete(name),
  });
  return Object.assign(keystore, { entries });
}

/** A terminal of the example, at `serverUrl`, that keeps what it says and is typed at by the case. Its keystore is a new one, unless the case has one. */
export async function aTerminal(world: World, { serverUrl = world.server.url, wallet = WALLET, keystore = aKeystore() }: { serverUrl?: string; wallet?: string; keystore?: Keystore } = {}) {
  const said: string[] = [];
  const typed: (string | undefined)[] = [];
  let wake = (): void => undefined;
  async function* lines(): AsyncGenerator<string> {
    for (;;) {
      while (typed.length > 0) {
        const line = typed.shift();
        if (line === undefined) return;
        yield line;
      }
      await new Promise<void>((resolve) => (wake = resolve));
    }
  }
  const agent = await startWalletAgent({ serverUrl, wallet, fetchProvider: world.network, pollMs: 10, keystore });
  const done = runTerminal(agent, { serverUrl, lines: lines(), say: (line) => said.push(line) });

  return {
    agent,
    said,
    type(line: string | undefined): void {
      typed.push(line);
      wake();
    },
    /** Waits until the terminal has said a line with `text` in it `times` times, and gives the last one. */
    heard: (text: string, times = 1): Promise<string> =>
      vi.waitFor(() => {
        const matching = said.filter((line) => line.includes(text));
        expect(matching.length, `"${text}" in:\n${said.join('\n')}`).toBeGreaterThanOrEqual(times);
        return matching.at(-1)!;
      }, HEARD_WITHIN_MS),
    /** Types no more, declines what is still asked, and waits until each call has come to its end. */
    async end(): Promise<void> {
      for (const [id, { state }] of world.wallet.kept) if (state === 'asking') world.wallet.end(id, 'declined');
      this.type(undefined);
      await done;
      await agent.close();
    },
  };
}

/** The id the wallet gave the request whose link `line` shows. */
export const requestIn = (line: string): string => line.split('/approve/#')[1]!;
