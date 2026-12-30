/**
 * Test helper: wallets that take call records, as a sender meets them. A wallet has a DID document
 * naming the address of its service, and an address that answers each request as a case says. The
 * requests are kept, so a case sees what was sent, to where, and in what order.
 */
import { vi } from 'vitest';
import type { FetchProvider } from '../../../providers/base.js';
import type { DIDDocument } from '../../vc-verifier.types.js';

/** What a wallet answers one request with: a status, its body and headers, or a throw. */
export type WalletAnswer = { status: number; body?: unknown; headers?: Record<string, string> } | Error | 'hang';

/** How a wallet answers a request. */
export type Answering = (request: SentRequest) => WalletAnswer | Promise<WalletAnswer>;

export interface SentRequest {
  readonly url: string;
  readonly records: readonly string[];
  readonly bytes: number;
  /** When it was sent, in milliseconds since the epoch. */
  readonly at: number;
  readonly init: Record<string, unknown>;
}

export interface TestWallets {
  readonly provider: FetchProvider;
  /** Every request sent, in order. */
  readonly sent: SentRequest[];
  /** The DIDs the sender asked to resolve. */
  readonly resolved: string[];
  /** Add a wallet, its address and how it answers, at once or after a while: by default every record kept. */
  add(did: string, options?: { address?: string; answer?: Answering; service?: boolean }): void;
}

/** The answer of a wallet that keeps every record it is sent. */
export const keepsAll = (request: SentRequest): WalletAnswer => answersEach(request, { status: 'kept' });

/** The answer that says `result` of every record. */
export const answersEach = ({ records }: SentRequest, result: unknown): WalletAnswer => ({ status: 200, body: { results: records.map(() => result) } });

/** Answers as `answer` does, `ms` after it is asked. */
export const after = (ms: number, answer: Answering = keepsAll): Answering => async (request) => {
  await new Promise((resolve) => setTimeout(resolve, ms));
  return answer(request);
};

export function testWallets(): TestWallets {
  const documents = new Map<string, DIDDocument>();
  const answers = new Map<string, Answering>();
  const sent: SentRequest[] = [];
  const resolved: string[] = [];
  const provider = {
    resolveDID: async (did: string) => (resolved.push(did), documents.get(did) ?? null),
    fetch: vi.fn(async (url: string, init: { body?: string; signal?: AbortSignal } & Record<string, unknown>) => {
      const body = String(init.body ?? '');
      const request: SentRequest = { url, records: (JSON.parse(body) as { records: string[] }).records, bytes: Buffer.byteLength(body), at: Date.now(), init };
      sent.push(request);
      const answer = (await answers.get(url)?.(request)) ?? { status: 404 };
      if (answer === 'hang') return new Promise<Response>((_resolve, reject) => init.signal?.addEventListener('abort', () => reject(new Error('aborted'))));
      if (answer instanceof Error) throw answer;
      const text = typeof answer.body === 'string' ? answer.body : JSON.stringify(answer.body ?? {});
      return new Response(text, { status: answer.status, headers: { 'content-type': 'application/json', ...answer.headers } });
    }),
    fetchStatusList: async () => null,
    fetchDelegationChain: async () => [],
  } as unknown as FetchProvider;
  return {
    provider,
    sent,
    resolved,
    add(did, { address = `https://${did.slice('did:web:'.length)}/api/call-records`, answer = keepsAll, service = true } = {}) {
      documents.set(did, { id: did, ...(service ? { service: [{ id: '#call-records', type: 'KyaOsCallRecords', serviceEndpoint: { records: address } }] } : {}) } as unknown as DIDDocument);
      answers.set(address, answer);
    },
  };
}
