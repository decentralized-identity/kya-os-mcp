/**
 * A host's session store that fails, or does not answer, once a session is open. The session is read
 * to prove a result, after the tool has run, so the caller has to get that result: a call that ends
 * in an error or in nothing is made again, and the tool then runs twice.
 */
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { withKyaOs } from '../with-kya-os-server.js';
import { toMcpToolCallback } from '../mcp-tool-callback.js';
import { MemorySessionStore } from '../../session/session-store.js';
import { logger } from '../../logging/index.js';
import type { AuditEventInput } from '../../audit/types.js';
import { createMiddleware, crypto, handshake, proofOf, served } from './helpers/received-proof.js';

const DEADLINE_MS = 50;
/** What a result says that goes out without its proof. The words are fixed: the store's own are the operator's. */
const UNPROVEN = { proofError: expect.stringMatching(/^Proof generation failed . response is unproven$/) as unknown };
const STORE_WORDS = 'connect ECONNREFUSED 10.1.2.3:6379';

type Operation = 'get' | 'set' | 'delete' | 'entries' | 'cleanup';
type How = 'fails' | 'hangs';
const LOGGED: Record<How, string> = { fails: STORE_WORDS, hangs: 'the session store did not answer within 50 ms' };

/** A session store in memory whose `operation`, once broken, fails or hangs after `answers` more answers. */
class BreakableStore extends MemorySessionStore {
  private broken: { how: How; operation: Operation; answers: number } | undefined;

  constructor() {
    super();
    for (const operation of ['get', 'set', 'delete', 'entries', 'cleanup'] as const) {
      const works = (this[operation] as (...given: unknown[]) => Promise<unknown>).bind(this);
      Object.assign(this, {
        [operation]: (...given: unknown[]) => {
          if (this.broken?.operation !== operation || this.broken.answers-- > 0) return works(...given);
          return this.broken.how === 'fails' ? Promise.reject(new Error(STORE_WORDS)) : new Promise(() => undefined);
        },
      });
    }
  }

  break(how: How, operation: Operation, answers = 0): void {
    this.broken = { how, operation, answers };
  }

  mend(): void {
    this.broken = undefined;
  }
}

const EACH = (['fails', 'hangs'] as const).flatMap((how) => (['get', 'set'] as const).map((operation) => [how, operation] as const));

let error: MockInstance;
beforeEach(() => { error = vi.spyOn(logger, 'error').mockImplementation(() => undefined); });
afterEach(() => { vi.restoreAllMocks(); });
/** What the log was told of errors. */
const logged = (): string[] => error.mock.calls.map((said) => JSON.stringify(said));

/** A server whose tool `pay` counts its runs, with one open session, and the audit events since. */
async function shop() {
  const store = new BreakableStore();
  const events: string[] = [];
  const kyaos = await served(await createMiddleware({
    session: { sessionTtlMinutes: 60, sessionStore: store },
    delegation: { dependencyTimeoutMs: DEADLINE_MS },
    audit: {
      record: async (event: AuditEventInput) => {
        const { verificationCode } = (event.details ?? {}) as { verificationCode?: string };
        events.push([event.eventType, verificationCode].filter(Boolean).join(' '));
        return { status: 'pending', event: event as never };
      },
    },
  }));
  const sessionId = await handshake(kyaos);
  const run = vi.fn(async () => ({ content: [{ type: 'text', text: 'paid' }], _meta: { traceparent: '00-abc-01' } }));
  events.length = 0;
  return { store, events, kyaos, sessionId, run, pay: kyaos.wrapWithProof('pay', run) };
}

describe("a call whose tool has run, while the host's session store is down", () => {
  describe.each([['the session the host passes', true], ["the server's latest session", false]])('under %s', (_which, passed) => {
    it.each(EACH)('is answered once, with the result and no proof, where the store %s at %s', async (how, operation) => {
      const { store, events, sessionId, run, pay } = await shop();
      store.break(how, operation);
      const result = await pay({}, passed ? sessionId : undefined);

      expect(run).toHaveBeenCalledTimes(1);
      expect(result).toEqual({ content: [{ type: 'text', text: 'paid' }], _meta: { traceparent: '00-abc-01', ...UNPROVEN } });
      expect(events).toEqual(['tool.call.started', 'proof.rejected PROOF_SESSION_UNAVAILABLE', 'tool.call.completed']);
      expect(logged()).toEqual([expect.stringContaining(LOGGED[how])]);

      store.mend();
      expect(proofOf(await pay({}, passed ? sessionId : undefined))).toBeDefined();
      expect(run).toHaveBeenCalledTimes(2);
    });
  });

  it.each(EACH)('is answered the same where the store %s at %s only as the result is sent', async (how, operation) => {
    const { store, events, sessionId, run, pay } = await shop();
    store.break(how, operation, 1);
    expect(await pay({}, sessionId)).toEqual({ content: [{ type: 'text', text: 'paid' }], _meta: { traceparent: '00-abc-01', ...UNPROVEN } });
    expect(run).toHaveBeenCalledTimes(1);
    expect(events).toEqual(['tool.call.started', 'proof.rejected PROOF_SESSION_UNAVAILABLE', 'tool.call.completed']);
    expect(logged()).toEqual([expect.stringContaining(LOGGED[how])]);
  });

  it.each(['entries', 'delete', 'cleanup'] as const)('is answered where the store hangs at %s as the server looks for sessions that have ended', async (operation) => {
    const { store, kyaos, sessionId, run, pay } = await shop();
    // Sessions of clients that left: each would be dropped, and a deadline for each alone would add up.
    const left = (await store.get(sessionId))!;
    for (let one = 0; one < 100; one += 1) await store.set(`left-${one}`, { ...left, sessionId: `left-${one}`, lastActivity: 0 });
    store.break('hangs', operation);
    const started = performance.now();
    const result = await pay({});
    expect(performance.now() - started).toBeLessThan(10 * DEADLINE_MS);
    expect(result.content).toEqual([{ type: 'text', text: 'paid' }]);
    expect(run).toHaveBeenCalledTimes(1);
    expect(logged()).toEqual([expect.stringContaining('the session sweep did not answer within 50 ms')]);
    expect(kyaos.sessionManager.getStats().activeSessions).toBeGreaterThan(0);
  });
});

describe("a refusal, while the host's session store is down", () => {
  it.each(EACH)('is sent as it is, and says that it has no proof, where the store %s at %s', async (how, operation) => {
    const { store, events, kyaos, sessionId } = await shop();
    store.break(how, operation);
    const refusal = { content: [{ type: 'text', text: 'Over the limit.' }], isError: true };
    const result = await kyaos.proveOutcome!({ toolName: 'pay', args: {}, outcome: 'denied', reason: 'limit', result: refusal, sessionId });
    expect(result).toEqual({ ...refusal, _meta: { 'org.kya-os/audit': { terminal: true, outcome: 'denied' }, ...UNPROVEN } });
    expect(events.at(-1)).toBe('proof.rejected OUTCOME_PROOF_GENERATION_FAILED');
    expect(logged()).toEqual([expect.stringContaining(LOGGED[how])]);
  });
});

describe('a client of withKyaOs', () => {
  it.each(EACH)('gets one answer for one run of a wrapped tool, and never the words of the store, where the store %s at %s', async (how, operation) => {
    const store = new BreakableStore();
    const server = new McpServer({ name: 'shop', version: '1.0.0' });
    const kyaos = await withKyaOs(server, { crypto, session: { sessionStore: store }, delegation: { dependencyTimeoutMs: DEADLINE_MS } });
    let ran = 0;
    const count = async () => ({ content: [{ type: 'text' as const, text: `paid ${(ran += 1)}` }] });
    server.registerTool('wrapped', { description: 'Pay' }, toMcpToolCallback(kyaos.wrapWithProof('wrapped', count)));
    server.registerTool('plain', { description: 'Pay' }, count);
    const client = new Client({ name: 'agent', version: '1.0.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    try {
      for (const name of ['wrapped', 'plain']) {
        expect(proofOf(await client.callTool({ name, arguments: {} }))).toBeDefined();
        store.break(how, operation);
        const before = ran;
        const result = await client.callTool({ name, arguments: {} });
        expect(ran).toBe(before + 1);
        expect(result.isError).toBeUndefined();
        expect(result.content).toEqual([{ type: 'text', text: `paid ${ran}` }]);
        expect(result._meta).toEqual(UNPROVEN);
        expect(JSON.stringify(result)).not.toContain(STORE_WORDS);
        store.mend();
      }
    } finally {
      await client.close();
    }
  });
});
