/**
 * Session Manager Tests — @kya-os/mcp
 *
 * Verifies platform-agnostic SessionManager behaviour:
 * - Nonce format identical to existing implementation
 * - TTL / expiry behaviour unchanged
 * - getSession returns correct session by ID
 * - validateHandshake behaviour unchanged
 *
 * NodeCryptoProvider is injected (test environment is Node.js).
 */

import { describe, it, expect, beforeEach, vi, afterEach } from "vitest";
import { SessionManager, createHandshakeRequest, validateHandshakeFormat } from "../manager.js";
import type { SessionConfig } from "../manager.js";
import { MemorySessionStore } from "../session-store.js";
import type { HandshakeRequest, NonceCache } from "../../types/protocol.js";
import { MemoryNonceCacheProvider } from "../../providers/memory.js";
import { logger } from "../../logging/index.js";
import { AUTH_NONCE_TTL_MS, ANON_NONCE_TTL_MS } from "../../types/protocol.js";

// NodeCryptoProvider for test environment (Node.js)
import { NodeCryptoProvider } from "../../__tests__/utils/node-crypto-provider.js";

const cryptoProvider = new NodeCryptoProvider();

function makeSessionManager(config: SessionConfig = {}): SessionManager {
  return new SessionManager(cryptoProvider, config);
}

function makeRequest(overrides: Partial<HandshakeRequest> = {}): HandshakeRequest {
  return {
    nonce: SessionManager.generateNonce(),
    audience: "example.com",
    timestamp: Math.floor(Date.now() / 1000),
    agentDid: "did:key:zAgent",
    ...overrides,
  };
}

describe("SessionManager", () => {
  let manager: SessionManager;

  beforeEach(() => {
    manager = makeSessionManager();
  });

  describe("Nonce format", () => {
    it("should generate nonce as base64url string", () => {
      const nonce = SessionManager.generateNonce();
      expect(typeof nonce).toBe("string");
      expect(nonce.length).toBeGreaterThan(0);
      // base64url uses A-Z a-z 0-9 - _ (no padding)
      expect(nonce).toMatch(/^[A-Za-z0-9_-]+$/);
    });

    it("should generate unique nonces", () => {
      const nonces = new Set(Array.from({ length: 20 }, () => SessionManager.generateNonce()));
      expect(nonces.size).toBe(20);
    });

    it("should generate nonces of consistent entropy (16-byte = ~22 base64url chars)", () => {
      const nonce = SessionManager.generateNonce();
      // 16 bytes base64url → ceil(16 * 4/3) = 22 chars (no padding)
      expect(nonce.length).toBeGreaterThanOrEqual(20);
      expect(nonce.length).toBeLessThanOrEqual(24);
    });
  });

  describe("Handshake validation", () => {
    it("admits once across managers sharing the same atomic provider", async () => {
      const nonceCache = new MemoryNonceCacheProvider();
      const first = makeSessionManager({ nonceCache });
      const second = makeSessionManager({ nonceCache });
      const request = makeRequest();
      const results = await Promise.all([first.validateHandshake(request), second.validateHandshake(request)]);
      expect(results.filter(result => result.success)).toHaveLength(1);
      expect(results.find(result => !result.success)?.error?.code).toBe("nonce_replay");
    });

    it("does not consume a nonce for a wrong audience", async () => {
      const nonceCache = new MemoryNonceCacheProvider();
      const consume = vi.spyOn(nonceCache, "consume");
      const server = makeSessionManager({ nonceCache, serverDid: "did:web:server.example" });
      const request = makeRequest();
      expect((await server.validateHandshake(request)).success).toBe(false);
      expect(consume).not.toHaveBeenCalled();
      expect((await server.validateHandshake({ ...request, audience: "did:web:server.example" })).success).toBe(true);
    });

    it("falls back to has/add for a provider without consume and rejects a sequential replay", async () => {
      const seen = new Set<string>();
      const legacy = {
        has: vi.fn(async (nonce: string, did?: string) => seen.has(`${did}\0${nonce}`)),
        add: vi.fn(async (nonce: string, _ttl: number, did?: string) => { seen.add(`${did}\0${nonce}`); }),
        cleanup: vi.fn(),
      };
      const server = makeSessionManager({ nonceCache: legacy as unknown as NonceCache });
      const request = makeRequest();
      expect((await server.validateHandshake(request)).success).toBe(true);
      expect((await server.validateHandshake(request)).error?.code).toBe("nonce_replay");
      expect(legacy.add).toHaveBeenCalledOnce();
    });

    it("refuses a provider without consume at construction when requireAtomicNonce is set", () => {
      const legacy = { has: vi.fn().mockResolvedValue(false), add: vi.fn(), cleanup: vi.fn() };
      expect(() => makeSessionManager({
        nonceCache: legacy as unknown as NonceCache,
        requireAtomicNonce: true,
      })).toThrow("requireAtomicNonce");
    });

    it("fails closed when atomic storage is unavailable", async () => {
      const nonceCache = new MemoryNonceCacheProvider();
      vi.spyOn(nonceCache, "consume").mockRejectedValue(new Error("Storage unavailable"));
      const server = makeSessionManager({ nonceCache });
      const result = await server.validateHandshake(makeRequest());
      expect(result.success).toBe(false);
      expect(result.session).toBeUndefined();
    });

    describe("where a store it asks cannot answer", () => {
      const down = async (): Promise<never> => { throw new Error("connect ECONNREFUSED 10.1.2.3:6379"); };
      const never = <T>(): Promise<T> => new Promise<T>(() => undefined);
      const withNonces = (consume: () => Promise<boolean>) => ({ nonceCache: Object.assign(new MemoryNonceCacheProvider(), { consume }) });
      const withSessions = (set: () => Promise<void>) => ({ nonceCache: new MemoryNonceCacheProvider(), sessionStore: Object.assign(new MemorySessionStore(), { set }) });
      const REFUSED = {
        success: false,
        error: {
          code: "handshake_failed",
          message: "The handshake could not be checked; the verifier's log says why",
          remediation: "Try again in a moment, with a new nonce",
        },
      };

      it.each<[string, () => SessionConfig, RegExp]>([
        ["the store of nonces fails", () => withNonces(down), /connect ECONNREFUSED 10\.1\.2\.3:6379$/],
        ["the store of nonces does not answer in time", () => withNonces(never<boolean>), /the nonce cache did not answer within 50 ms$/],
        ["the store of sessions fails", () => withSessions(down), /connect ECONNREFUSED 10\.1\.2\.3:6379$/],
        ["the store of sessions does not answer in time", () => withSessions(never<void>), /the session store did not answer within 50 ms$/],
      ])("refuses the handshake where %s, in the same words, and logs why", async (_what, stores, why) => {
        const server = makeSessionManager({ ...stores(), dependencyTimeoutMs: 50 });
        const warn = vi.spyOn(logger, "warn").mockImplementation(() => undefined);
        expect(await server.validateHandshake(makeRequest())).toEqual(REFUSED);
        expect(warn.mock.calls).toEqual([[expect.stringMatching(why)]]);
        warn.mockRestore();
      });

      it("makes no session where the store says too late that the nonce is new", async () => {
        let answer: (fresh: boolean) => void = () => undefined;
        const sessionStore = new MemorySessionStore();
        const set = vi.spyOn(sessionStore, "set");
        const server = makeSessionManager({ ...withNonces(() => new Promise<boolean>((resolve) => (answer = resolve))), sessionStore, dependencyTimeoutMs: 50 });
        expect(await server.validateHandshake(makeRequest())).toEqual(REFUSED);
        answer(true);
        await new Promise((resolve) => setTimeout(resolve, 20));
        expect(set).not.toHaveBeenCalled();
      });

      it.each([0, -1, Number.NaN, Number.POSITIVE_INFINITY, "50", null])("refuses at construction a dependencyTimeoutMs of %s", (dependencyTimeoutMs) => {
        expect(() => makeSessionManager({ dependencyTimeoutMs: dependencyTimeoutMs as number })).toThrow(/dependencyTimeoutMs must be a number of milliseconds/);
      });
    });

    it("should create a valid session on correct handshake", async () => {
      const request = makeRequest();
      const result = await manager.validateHandshake(request);

      expect(result.success).toBe(true);
      expect(result.session).toBeDefined();
      expect(result.session?.audience).toBe(request.audience);
      expect(result.session?.nonce).toBe(request.nonce);
      expect(result.session?.identityState).toBe("anonymous");
    });

    it("should return session ID with kyaos_ prefix", async () => {
      const request = makeRequest();
      const result = await manager.validateHandshake(request);

      expect(result.session?.sessionId).toMatch(/^kyaos_/);
    });

    it("should reject request with stale timestamp", async () => {
      const staleTs = Math.floor(Date.now() / 1000) - 200; // 200s ago, skew is 120s
      const request = makeRequest({ timestamp: staleTs });
      const result = await manager.validateHandshake(request);

      expect(result.success).toBe(false);
      expect(result.error?.code).toBe("handshake_failed");
    });

    it("should accept request within timestamp skew", async () => {
      const slightlyOldTs = Math.floor(Date.now() / 1000) - 60; // 60s ago, within 120s default
      const request = makeRequest({ timestamp: slightlyOldTs });
      const result = await manager.validateHandshake(request);

      expect(result.success).toBe(true);
    });

    it("should reject replayed nonce", async () => {
      const request = makeRequest();
      await manager.validateHandshake(request);

      // Same request again (same nonce)
      const second = await manager.validateHandshake(request);
      expect(second.success).toBe(false);
      expect(second.error?.code).toBe("nonce_replay");
    });

    it("should accept different nonces in succession", async () => {
      const r1 = makeRequest();
      const r2 = makeRequest(); // fresh nonce

      const res1 = await manager.validateHandshake(r1);
      const res2 = await manager.validateHandshake(r2);

      expect(res1.success).toBe(true);
      expect(res2.success).toBe(true);
    });
  });

  describe("Session lookup — getSession", () => {
    describe("where the session store does not answer", () => {
      const TOO_LATE = /^the session store did not answer within 50 ms$/;
      const never = () => new Promise<never>(() => undefined);

      it.each([
        ["get", "the read", {}],
        ["set", "the renewal", {}],
        ["delete", "the end of an idle session", { lastActivity: 0 }],
        ["delete", "the end of a session past its lifetime", { createdAt: 0 }],
      ] as const)("gives up at the deadline where it hangs at %s, for %s", async (operation, _what, changed) => {
        const sessionStore = new MemorySessionStore();
        const sm = makeSessionManager({ sessionStore, dependencyTimeoutMs: 50, absoluteSessionLifetime: 60 });
        const { sessionId } = (await sm.validateHandshake(makeRequest())).session!;
        Object.assign((await sessionStore.get(sessionId))!, changed);
        Object.assign(sessionStore, { [operation]: never });
        await expect(sm.getSession(sessionId)).rejects.toThrow(TOO_LATE);
      });

      it("leaves no timer behind once the store has answered, or has failed", async () => {
        const sessionStore = new MemorySessionStore();
        const sm = makeSessionManager({ sessionStore });
        const { sessionId } = (await sm.validateHandshake(makeRequest())).session!;
        vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
        try {
          expect(await sm.getSession(sessionId)).not.toBeNull();
          Object.assign(sessionStore, { get: async () => { throw new Error("store offline"); } });
          await expect(sm.getSession(sessionId)).rejects.toThrow("store offline");
          expect(vi.getTimerCount()).toBe(0);
        } finally {
          vi.useRealTimers();
        }
      });

      it("gives the read and the renewal one deadline between them, and renews nothing after it", async () => {
        const sessionStore = new MemorySessionStore();
        const sm = makeSessionManager({ sessionStore, dependencyTimeoutMs: 50 });
        const { sessionId } = (await sm.validateHandshake(makeRequest())).session!;
        const session = (await sessionStore.get(sessionId))!;
        const after = <T>(ms: number, value: T) => new Promise<T>((resolve) => setTimeout(() => resolve(value), ms));
        const set = vi.fn(() => after(35, undefined));
        Object.assign(sessionStore, { get: () => after(35, session), set });
        await expect(sm.getSession(sessionId)).rejects.toThrow(TOO_LATE);
        Object.assign(sessionStore, { get: () => after(70, session) });
        set.mockClear();
        await expect(sm.getSession(sessionId)).rejects.toThrow(TOO_LATE);
        await after(60, undefined);
        expect(set).not.toHaveBeenCalled();
      });

      it("hands on what the store fails with", async () => {
        const sessionStore = Object.assign(new MemorySessionStore(), { get: async () => { throw new Error("store offline"); } });
        await expect(makeSessionManager({ sessionStore }).getSession("kyaos_any")).rejects.toThrow("store offline");
      });
    });

    it("should return session by ID after handshake", async () => {
      const request = makeRequest();
      const { session } = await manager.validateHandshake(request);
      expect(session).toBeDefined();

      const found = await manager.getSession(session!.sessionId);
      expect(found).toBeDefined();
      expect(found?.sessionId).toBe(session!.sessionId);
    });

    it("should return null for unknown session ID", async () => {
      const found = await manager.getSession("kyaos_does-not-exist");
      expect(found).toBeNull();
    });

    it("should update lastActivity on each getSession call", async () => {
      const request = makeRequest();
      const { session } = await manager.validateHandshake(request);

      const before = session!.lastActivity;
      // Artificially advance lastActivity to simulate time passing
      await new Promise((r) => setTimeout(r, 10));
      const found = await manager.getSession(session!.sessionId);

      // lastActivity should be updated (>= before)
      expect(found!.lastActivity).toBeGreaterThanOrEqual(before);
    });
  });

  describe("Session expiry — TTL behaviour", () => {
    it("should expire idle sessions after TTL", async () => {
      // Use 1-minute TTL but manually manipulate lastActivity
      const sm = makeSessionManager({ sessionTtlMinutes: 1 });
      const request = makeRequest();
      const { session } = await sm.validateHandshake(request);
      expect(session).toBeDefined();

      // Backdate lastActivity beyond TTL (simulate 70s of idle)
      session!.lastActivity = Math.floor(Date.now() / 1000) - 70;
      // Directly set in sessions map via cleanup
      await sm.cleanup();

      const found = await sm.getSession(session!.sessionId);
      expect(found).toBeNull();
    });

    it("should not expire active sessions within TTL", async () => {
      const sm = makeSessionManager({ sessionTtlMinutes: 30 });
      const request = makeRequest();
      const { session } = await sm.validateHandshake(request);
      expect(session).toBeDefined();

      const found = await sm.getSession(session!.sessionId);
      expect(found).not.toBeNull();
    });

    it("should expire sessions beyond absolute lifetime", async () => {
      const sm = makeSessionManager({ absoluteSessionLifetime: 1 });
      const request = makeRequest();
      const { session } = await sm.validateHandshake(request);
      expect(session).toBeDefined();

      // Backdate createdAt beyond 1-minute absolute lifetime
      session!.createdAt = Math.floor(Date.now() / 1000) - 65;
      await sm.cleanup();

      const found = await sm.getSession(session!.sessionId);
      expect(found).toBeNull();
    });
  });

  describe("Protocol version", () => {
    it("refuses a handshake of another major version before it spends the nonce", async () => {
      const request = makeRequest({ clientProtocolVersion: "2.0" });
      const refused = await manager.validateHandshake(request);

      expect(refused).toMatchObject({ success: false, error: { code: "protocol_version_unsupported" } });
      expect((await manager.validateHandshake({ ...request, clientProtocolVersion: "1.0" })).success).toBe(true);
    });
  });

  describe("Client metadata", () => {
    it("records trimmed client metadata on the session, with a generated client id", async () => {
      const result = await manager.validateHandshake(makeRequest({
        clientInfo: { name: "  Inspector  ", version: "", title: 42 } as unknown as HandshakeRequest["clientInfo"],
        clientProtocolVersion: "2026-07-28",
      }));

      expect(result.session!.clientInfo).toMatchObject({
        name: "Inspector",
        version: undefined,
        title: undefined,
        protocolVersion: "2026-07-28",
      });
      expect(result.session!.clientInfo!.clientId).toMatch(/^client_[0-9a-f]{12}$/);
    });

    it("names a client that sent only its protocol version 'unknown'", async () => {
      const result = await manager.validateHandshake(makeRequest({ clientProtocolVersion: "2026-07-28" }));

      expect(result.session!.clientInfo).toMatchObject({ name: "unknown", protocolVersion: "2026-07-28" });
    });
  });

  describe("Reading an expired session", () => {
    afterEach(() => {
      vi.useRealTimers();
    });

    async function openSession(sm: SessionManager): Promise<string> {
      return (await sm.validateHandshake(makeRequest())).session!.sessionId;
    }

    it("drops a session that has idled past its TTL when it is read", async () => {
      vi.useFakeTimers();
      const sm = makeSessionManager({ sessionTtlMinutes: 1 });
      const sessionId = await openSession(sm);
      expect(await sm.getSession(sessionId)).not.toBeNull();

      vi.advanceTimersByTime(61_000);

      expect(await sm.getSession(sessionId)).toBeNull();
      expect(sm.getStats().activeSessions).toBe(0);
    });

    it("drops an active session past its absolute lifetime when it is read", async () => {
      vi.useFakeTimers();
      const sm = makeSessionManager({ sessionTtlMinutes: 60, absoluteSessionLifetime: 1 });
      const sessionId = await openSession(sm);

      // Kept active within the idle TTL, but older than the absolute lifetime.
      vi.advanceTimersByTime(40_000);
      expect(await sm.getSession(sessionId)).not.toBeNull();
      vi.advanceTimersByTime(30_000);

      expect(await sm.getSession(sessionId)).toBeNull();
      expect(sm.getStats().activeSessions).toBe(0);
    });
  });

  describe("Custom timestamp skew", () => {
    it("should use custom timestampSkewSeconds when provided", async () => {
      const sm = makeSessionManager({ timestampSkewSeconds: 30 });

      // 40s stale — should fail with 30s skew
      const staleRequest = makeRequest({
        timestamp: Math.floor(Date.now() / 1000) - 40,
      });
      const result = await sm.validateHandshake(staleRequest);

      expect(result.success).toBe(false);
    });

    it("should accept request within custom skew", async () => {
      const sm = makeSessionManager({ timestampSkewSeconds: 60 });

      // 50s stale — should pass with 60s skew
      const request = makeRequest({
        timestamp: Math.floor(Date.now() / 1000) - 50,
      });
      const result = await sm.validateHandshake(request);

      expect(result.success).toBe(true);
    });
  });

  describe("getStats", () => {
    it("should report zero active sessions initially", () => {
      const stats = manager.getStats();
      expect(stats.activeSessions).toBe(0);
    });

    it("should report correct count after handshakes", async () => {
      await manager.validateHandshake(makeRequest());
      await manager.validateHandshake(makeRequest());

      const stats = manager.getStats();
      expect(stats.activeSessions).toBe(2);
    });
  });

  describe("clearSessions", () => {
    it("should clear all sessions", async () => {
      await manager.validateHandshake(makeRequest());
      await manager.clearSessions();

      const stats = manager.getStats();
      expect(stats.activeSessions).toBe(0);
    });
  });

  describe("injected SessionStore", () => {
    it("routes get/set/delete through an injected store (parity with the default)", async () => {
      const store = new MemorySessionStore();
      const sm = makeSessionManager({ sessionStore: store });

      const result = await sm.validateHandshake(makeRequest());
      expect(result.success).toBe(true);
      const sessionId = result.session!.sessionId;

      // The injected store holds the session, and the manager reads through it.
      expect(store.size()).toBe(1);
      expect(await sm.getSession(sessionId)).not.toBeNull();
      expect((await store.get(sessionId))?.sessionId).toBe(sessionId);

      await sm.clearSessions();
      expect(store.size()).toBe(0);
      expect(await sm.getSession(sessionId)).toBeNull();
    });
  });

  describe("setServerDid", () => {
    it("should include serverDid in session when set", async () => {
      manager.setServerDid("did:web:example.com:server");
      const request = makeRequest({ audience: "did:web:example.com:server" });
      const { session } = await manager.validateHandshake(request);

      expect(session?.serverDid).toBe("did:web:example.com:server");
    });
  });

  describe("Audience validation", () => {
    it("should reject handshake when audience doesn't match serverDid", async () => {
      const sm = makeSessionManager({ serverDid: "did:web:example.com:server" });
      const request = makeRequest({ audience: "did:web:other.com:server" });
      const result = await sm.validateHandshake(request);

      expect(result.success).toBe(false);
      expect(result.error?.code).toBe("handshake_failed");
      expect(result.error?.message).toContain("Audience mismatch");
    });

    it("should accept handshake when audience matches serverDid", async () => {
      const sm = makeSessionManager({ serverDid: "did:web:example.com:server" });
      const request = makeRequest({ audience: "did:web:example.com:server" });
      const result = await sm.validateHandshake(request);

      expect(result.success).toBe(true);
      expect(result.session?.audience).toBe("did:web:example.com:server");
    });

    it("should accept handshake when serverDid is not configured (backward compat)", async () => {
      const sm = makeSessionManager(); // No serverDid configured
      const request = makeRequest({ audience: "any-audience" });
      const result = await sm.validateHandshake(request);

      expect(result.success).toBe(true);
    });
  });
});

describe("createHandshakeRequest", () => {
  it("should create a valid handshake request for an audience", () => {
    const req = createHandshakeRequest("example.com");

    expect(req.audience).toBe("example.com");
    expect(typeof req.nonce).toBe("string");
    expect(req.nonce.length).toBeGreaterThan(0);
    expect(typeof req.timestamp).toBe("number");
    expect(req.timestamp).toBeGreaterThan(0);
  });

  it("should generate unique nonces across calls", () => {
    const nonces = new Set(
      Array.from({ length: 20 }, () => createHandshakeRequest("test.com").nonce)
    );
    expect(nonces.size).toBe(20);
  });

  it("should use current timestamp", () => {
    const before = Math.floor(Date.now() / 1000);
    const req = createHandshakeRequest("test.com");
    const after = Math.floor(Date.now() / 1000);

    expect(req.timestamp).toBeGreaterThanOrEqual(before);
    expect(req.timestamp).toBeLessThanOrEqual(after);
  });
});

describe("validateHandshakeFormat", () => {
  it("should return true for a valid request", () => {
    const req = createHandshakeRequest("example.com");
    expect(validateHandshakeFormat(req)).toBe(true);
  });

  it("should return false for missing nonce", () => {
    expect(validateHandshakeFormat({ audience: "x", timestamp: 1 })).toBe(false);
  });

  it("should return false for empty nonce", () => {
    expect(validateHandshakeFormat({ nonce: "", audience: "x", timestamp: 1 })).toBe(false);
  });

  it("should return false for missing audience", () => {
    expect(validateHandshakeFormat({ nonce: "abc", timestamp: 1 })).toBe(false);
  });

  it("should return false for non-integer timestamp", () => {
    expect(validateHandshakeFormat({ nonce: "abc", audience: "x", timestamp: 1.5 })).toBe(false);
  });

  it("should return false for non-object", () => {
    expect(validateHandshakeFormat(null)).toBe(false);
    expect(validateHandshakeFormat("string")).toBe(false);
    expect(validateHandshakeFormat(42)).toBe(false);
  });
});

describe("Handshake nonce retention", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it.each([undefined, "did:key:zAgent"])("covers future timestamps through the final accepted second (%s)", async (agentDid) => {
    vi.setSystemTime(1_800_000_000_000);
    const manager = makeSessionManager();
    const request = makeRequest({ agentDid, timestamp: Math.floor(Date.now() / 1000) + 120 });
    expect((await manager.validateHandshake(request)).success).toBe(true);
    vi.advanceTimersByTime(240_999);
    await manager.cleanup();
    expect((await manager.validateHandshake(request)).error?.code).toBe("nonce_replay");
    vi.advanceTimersByTime(1);
    expect((await manager.validateHandshake(request)).error?.code).toBe("handshake_failed");
  });

  it("preserves the 60s anonymous minimum when it exceeds the validity window", async () => {
    const manager = makeSessionManager({ timestampSkewSeconds: 10 });
    const nonce = SessionManager.generateNonce();

    // First handshake succeeds
    const result1 = await manager.validateHandshake({
      nonce,
      audience: "example.com",
      timestamp: Math.floor(Date.now() / 1000),
      agentDid: undefined,
    });
    expect(result1.success).toBe(true);

    // Same nonce rejected immediately (still in cache)
    const result2 = await manager.validateHandshake({
      nonce,
      audience: "example.com",
      timestamp: Math.floor(Date.now() / 1000),
      agentDid: undefined,
    });
    expect(result2.success).toBe(false);

    // Advance time past 60s TTL
    vi.advanceTimersByTime(ANON_NONCE_TTL_MS + 1000);
    await manager.cleanup();

    // Same nonce should now be accepted (cache expired)
    const result3 = await manager.validateHandshake({
      nonce,
      audience: "example.com",
      timestamp: Math.floor(Date.now() / 1000),
      agentDid: undefined,
    });
    expect(result3.success).toBe(true);
  });

  it("preserves the 120s authenticated minimum when it exceeds the validity window", async () => {
    const manager = makeSessionManager({ timestampSkewSeconds: 10 });
    const nonce = SessionManager.generateNonce();
    const agentDid = "did:key:zAgent";

    // First handshake succeeds
    const result1 = await manager.validateHandshake({
      nonce,
      audience: "example.com",
      timestamp: Math.floor(Date.now() / 1000),
      agentDid,
    });
    expect(result1.success).toBe(true);

    // Advance 70s - still within 120s TTL
    vi.advanceTimersByTime(70_000);
    await manager.cleanup();

    // Same nonce still rejected (within 120s window) - use fresh timestamp
    const result2 = await manager.validateHandshake({
      nonce,
      audience: "example.com",
      timestamp: Math.floor(Date.now() / 1000),
      agentDid,
    });
    expect(result2.success).toBe(false);

    // Advance past 120s total
    vi.advanceTimersByTime(60_000);
    await manager.cleanup();

    // Same nonce should now be accepted - use fresh timestamp
    const result3 = await manager.validateHandshake({
      nonce,
      audience: "example.com",
      timestamp: Math.floor(Date.now() / 1000),
      agentDid,
    });
    expect(result3.success).toBe(true);
  });

  it("should expire anonymous nonce before authenticated nonce", async () => {
    const manager = makeSessionManager({ timestampSkewSeconds: 10 });
    const anonNonce = SessionManager.generateNonce();
    const authNonce = SessionManager.generateNonce();
    const agentDid = "did:key:zAgent";

    await manager.validateHandshake({
      nonce: anonNonce,
      audience: "example.com",
      timestamp: Math.floor(Date.now() / 1000),
      agentDid: undefined,
    });
    await manager.validateHandshake({
      nonce: authNonce,
      audience: "example.com",
      timestamp: Math.floor(Date.now() / 1000),
      agentDid,
    });

    // Advance 70s - anonymous should expire, authenticated should not
    vi.advanceTimersByTime(70_000);
    await manager.cleanup();

    // Anonymous nonce can be reused (expired) - use fresh timestamp
    const anonResult = await manager.validateHandshake({
      nonce: anonNonce,
      audience: "example.com",
      timestamp: Math.floor(Date.now() / 1000),
      agentDid: undefined,
    });
    expect(anonResult.success).toBe(true);

    // Authenticated nonce still blocked - use fresh timestamp
    const authResult = await manager.validateHandshake({
      nonce: authNonce,
      audience: "example.com",
      timestamp: Math.floor(Date.now() / 1000),
      agentDid,
    });
    expect(authResult.success).toBe(false);
  });
});

describe("Session metaPolicy", () => {
  it("should default to strict metaPolicy", async () => {
    const manager = makeSessionManager();
    const request = makeRequest();
    const { session } = await manager.validateHandshake(request);

    expect(session?.metaPolicy).toBe("strict");
  });

  it("should use configured metaPolicy", async () => {
    const manager = makeSessionManager({ metaPolicy: "allow-extensions" });
    const request = makeRequest();
    const { session } = await manager.validateHandshake(request);

    expect(session?.metaPolicy).toBe("allow-extensions");
  });
});
