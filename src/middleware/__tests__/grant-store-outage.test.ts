/**
 * A host's own store of grants that fails, or does not answer. The gate reads it for a call that
 * carries no grant, before the tool runs, and writes to it after it has verified one a call brought.
 * A read that fails says nothing of whether the agent has a grant, so the call is refused as one that
 * could not be checked and nobody is asked for another grant. A write that fails costs the memory of
 * a grant that was verified, and never the call it came with.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { hangFor, stopTheClock } from '../../__tests__/utils/deadlines.js';
import { logger } from '../../logging/index.js';
import { MemoryGrantStore } from '../../providers/grant-store.js';
import type { DelegationCredential } from '../../types/protocol.js';
import { WITHHELD_SUFFIX } from '../../utils/thrown-words.js';
import { KYA_OS_HOLDER_PROOF_META_KEY } from '../request-meta.js';
import type { KyaOsDelegationConfig } from '../with-kya-os.config-types.js';
import { delegate, party, type Party } from './helpers/delegating-party.js';
import { delegationGate, gateServer, type GateServer } from './helpers/delegation-gate.js';
import { anAgent, proofBy, type Agent } from './helpers/entry-notes.js';

const STORE_WORDS = 'connect ECONNREFUSED 10.1.2.3:6379';
const SESSION = 'a-session';
/** What the caller is told, whichever read failed and however: the store's own words are the operator's. */
const NOT_READ = { error: 'delegation_invalid', reason: `The grants kept for this call could not be read${WITHHELD_SUFFIX}`, unchecked: true };
const ASKED = { error: 'needs_authorization' };
/** The deadline of every case, which passes only where the store hangs. */
const DEADLINE_MS = 50;
stopTheClock();
const never = hangFor(DEADLINE_MS);

type How = 'fails' | 'hangs';
type Operation = 'getByAgent' | 'getBySession' | 'bind';
/** What the operator is told of each, and the code a read is refused with. */
const LOGGED: Record<How, readonly [words: string, code: string]> = {
  fails: [STORE_WORDS, 'runtime_error'],
  hangs: [`the grant store did not answer within ${DEADLINE_MS} ms`, 'deadline_exceeded'],
};

/** A store of grants in memory whose `operation`, once broken, fails or hangs, and which counts what it is asked. */
class BreakableStore extends MemoryGrantStore {
  private broken: { how: How; operation: Operation } | undefined;
  readonly asked: Operation[] = [];

  constructor() {
    super();
    for (const operation of ['getByAgent', 'getBySession', 'bind'] as const) {
      const works = (this[operation] as (...given: unknown[]) => Promise<unknown>).bind(this);
      Object.assign(this, {
        [operation]: (...given: unknown[]) => {
          this.asked.push(operation);
          if (this.broken?.operation !== operation) return works(...given);
          return this.broken.how === 'fails' ? Promise.reject(new Error(STORE_WORDS)) : never();
        },
      });
    }
  }

  break(how: How, operation: Operation): void {
    this.broken = { how, operation };
  }

  mend(): void {
    this.broken = undefined;
  }
}

let server: GateServer;
let agent: Agent;
let grant: DelegationCredential;
let issuer: string;
beforeAll(async () => {
  let user: Party;
  [server, agent, user] = await Promise.all([gateServer(), anAgent(), party()]);
  issuer = user.did;
  grant = await delegate(user, agent.did, { scopes: ['orders:place'], audience: server.did });
});
beforeEach(() => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  vi.spyOn(logger, 'error').mockImplementation(() => undefined);
});
afterEach(() => { vi.restoreAllMocks(); });

/** Each warning and error the operator is told, with what goes beside it. */
const logged = (): string[] => [logger.warn, logger.error].flatMap((log) => vi.mocked(log).mock.calls.map((said) => JSON.stringify(said)));

/** A gate over a store that can break, and its answers to calls that carry a grant, a proof alone, or neither. */
async function shop(config: KyaOsDelegationConfig = {}) {
  const store = new BreakableStore();
  const gate = await delegationGate({
    server, grantStore: store, trustedRootIssuers: [issuer], config: { holderBinding: 'enforce', dependencyTimeoutMs: DEADLINE_MS, ...config },
  });
  const proved = async () => ({ requestMeta: { [KYA_OS_HOLDER_PROOF_META_KEY]: await proofBy(agent, { audience: server.did, grant: 'none' }) } });
  return {
    store,
    runs: gate.runs,
    withGrant: async (sessionId?: string) => gate.refusal(grant, await proved(), sessionId),
    withProof: async (sessionId?: string) => gate.refusal(undefined, await proved(), sessionId),
    bare: (sessionId?: string) => gate.refusal(undefined, {}, sessionId),
    provedInSession: async () => gate.inSession(undefined, await proved()),
  };
}

const HOWS = ['fails', 'hangs'] as const;

describe('a read of the kept grants', () => {
  /** The read each call asks the store for: by its agent, where it brings a proof, and by its session. */
  const READS = {
    getByAgent: { config: {}, call: (at: Awaited<ReturnType<typeof shop>>) => at.withProof() },
    getBySession: { config: { holderBinding: 'off' }, call: (at: Awaited<ReturnType<typeof shop>>) => at.bare(SESSION) },
  } as const;
  const EACH = HOWS.flatMap((how) => (['getByAgent', 'getBySession'] as const).map((read) => [how, read] as const));

  it.each(EACH)('that %s at %s refuses the call as one that could not be checked, and asks nobody for a grant', async (how, read) => {
    const at = await shop(READS[read].config);
    at.store.break(how, read);
    expect(await READS[read].call(at)).toEqual(NOT_READ);
    expect(at.runs()).toBe(0);
    const [words, code] = LOGGED[how];
    expect(logged().filter((line) => line.includes(words) && line.includes(`"code":"${code}"`))).toHaveLength(1);
  });

  it.each(EACH)('that %s at %s leaves the kept grant, which runs the tool once the store answers', async (how, read) => {
    const at = await shop(READS[read].config);
    expect(await at.withGrant(SESSION)).toBe('ran');
    const call = () => (read === 'getByAgent' ? at.withProof(SESSION) : at.bare(SESSION));
    expect(await call()).toBe('ran');
    at.store.break(how, read);
    expect(await call()).toEqual(NOT_READ);
    at.store.mend();
    expect(await call()).toBe('ran');
    expect(at.runs()).toBe(3);
  });

  it('is asked once more by its session only where the first read answered', async () => {
    const at = await shop();
    at.store.break('fails', 'getByAgent');
    expect(await at.withProof(SESSION)).toEqual(NOT_READ);
    expect(at.store.asked).toEqual(['getByAgent']);
    at.store.break('fails', 'getBySession');
    expect(await at.withProof(SESSION)).toEqual(NOT_READ);
    expect(at.store.asked).toEqual(['getByAgent', 'getByAgent', 'getBySession']);
  });

  it('is not made for a call that brings neither a proof nor a session, whose person is asked as before', async () => {
    const at = await shop();
    for (const read of ['getByAgent', 'getBySession'] as const) {
      at.store.break('fails', read);
      expect(await at.bare()).toMatchObject(ASKED);
    }
    expect(at.store.asked).toEqual([]);
  });

  it('that answers with no grant has the person asked as before', async () => {
    const at = await shop();
    expect(await at.withProof(SESSION)).toMatchObject(ASKED);
  });

  it("that fails is refused under the server's signature, in the client's session", async () => {
    const at = await shop();
    at.store.break('fails', 'getByAgent');
    expect(await at.provedInSession()).toEqual({ outcome: NOT_READ.error, reason: NOT_READ.reason, proved: true, verified: true });
  });
});

describe('a write of a grant that was verified', () => {
  it.each(HOWS)('that %s costs the memory of the grant and not the call', async (how) => {
    const at = await shop();
    at.store.break(how, 'bind');
    expect(await at.withGrant(SESSION)).toBe('ran');
    expect(at.runs()).toBe(1);
    expect(logged().filter((line) => line.includes('Grant bind failed') && line.includes(LOGGED[how][0]))).toHaveLength(1);
    // Nothing was kept, so the next call without the grant is asked for one, and the one with it runs.
    expect(await at.withProof(SESSION)).toMatchObject(ASKED);
    expect(await at.withGrant(SESSION)).toBe('ran');
  });
});
