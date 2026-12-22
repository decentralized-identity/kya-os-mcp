/**
 * An agent of one MCP server. Where the server needs a grant a person gives, it has the person asked
 * at their wallet, waits for the answer, and collects the grant. `terminal.ts` is its host: it shows
 * the person the link and makes the calls.
 */
import { setTimeout as sleep } from 'node:timers/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ResultSchema } from '@modelcontextprotocol/sdk/types.js';
import { NodeCryptoProvider, type FetchProvider } from '@kya-os/mcp';
import { GrantAgentError, createGrantAgent, openLoopback, refusalReadingFetch, type CollectOutcome, type GrantApproval } from '@kya-os/mcp/agent';
import { createIssuerQuestions } from './issuer-question.js';
import { openKept, type Keystore } from './keystore.js';

export interface WalletAgentOptions {
  /** The address of the MCP server. */
  readonly serverUrl: string;
  /** The one wallet the agent goes to, as a DID. */
  readonly wallet: string;
  /** How the agent reads DID documents and calls the wallet. Default the network. */
  readonly fetchProvider?: FetchProvider;
  /** How often the agent asks the wallet whether the person has answered, in milliseconds. */
  readonly pollMs?: number;
  /** Where the agent keeps its key and its grants: `systemKeystore()` gives the operating system's. Without one they are gone when the agent stops. */
  readonly keystore?: Keystore;
}

export async function startWalletAgent({ serverUrl, wallet, fetchProvider, pollMs = 1_000, keystore }: WalletAgentOptions) {
  // <key>
  const crypto = new NodeCryptoProvider();
  const kept = await openKept(crypto, keystore);
  // </key>

  // <client>
  const client = new Client({ name: 'wallet-agent', version: '1.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(serverUrl), { fetch: refusalReadingFetch() }));
  // </client>

  // <agent>
  // Where no address can be opened on this machine, the person types the code.
  const loopback = await openLoopback().catch(() => undefined);

  // A grant of another issuer than the first is put to the person at the terminal, and is not taken on any answer but yes.
  const questions = createIssuerQuestions();
  const agent = createGrantAgent({
    identity: kept.identity,
    grants: kept.grants,
    issuer: kept.issuer,
    crypto,
    serverUrl,
    wallets: [wallet],
    name: 'Wallet agent example',
    loopback: loopback?.address,
    onIssuerChange: questions.ask,
    fetchProvider,
    send: (request) => client.request(request, ResultSchema),
  });
  // </agent>

  // <wait>
  /** Waits until the person has answered at the wallet, and says what came of it. */
  async function answerTo(approval: GrantApproval): Promise<CollectOutcome> {
    // Once the person approves, the wallet's page brings the one-time code to the loopback address.
    let code: string | undefined;
    const listen = (): void => void loopback?.codeFor(approval.id).then((brought) => (code = brought));
    listen();
    for (;;) {
      const outcome = await collect(approval, code);
      if (outcome.state === 'held' || outcome.state === 'ended') return outcome;
      // The page has made a new code since. The wallet takes few wrong ones, so the old one is sent once.
      if (outcome.state === 'code-wrong') {
        code = undefined;
        listen();
      }
      await sleep(pollMs);
    }
  }

  /** Asks the wallet once. One that cannot be reached is asked again until the request ends. */
  async function collect(approval: GrantApproval, code?: string): Promise<CollectOutcome> {
    try {
      return await approval.collect(code);
    } catch (error) {
      const passing = error instanceof GrantAgentError && error.fault === 'wallet_unavailable';
      if (!passing || Date.now() / 1000 > approval.expires) throw error;
      return { state: 'waiting' };
    }
  }
  // </wait>

  return {
    did: kept.identity.did,
    key: kept.key,
    questions,
    /** Makes the request, and keeps what the agent holds after it: a grant it took, or one it dropped. */
    async request(...input: Parameters<typeof agent.request>): ReturnType<typeof agent.request> {
      const outcome = await agent.request(...input);
      await kept.keep(agent);
      return outcome;
    },
    answerTo,
    async close(): Promise<void> {
      await Promise.all([loopback?.close(), client.close()]);
    },
  };
}

export type WalletAgent = Awaited<ReturnType<typeof startWalletAgent>>;
