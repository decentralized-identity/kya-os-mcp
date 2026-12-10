import { describe, expect, it, vi } from 'vitest';
import {
  AuthZenPolicyEngine,
  buildAuthZenEvaluationRequest,
  createAuthZenPolicyEngine,
  type AuthZenFetch,
} from '../authzen-pdp.js';
import type { PolicyRequest } from '../types.js';

function makeRequest(overrides?: Partial<PolicyRequest>): PolicyRequest {
  return {
    principal: { agentDid: 'did:key:z6MkAgent1', responsibleParty: 'did:web:corp.example' },
    action: { toolName: 'payments.transfer' },
    resource: { namespace: 'payments' },
    context: {
      delegatedScopes: ['payments:write'],
      budgetRemaining: 250,
      scopeMatched: true,
      humanApprovals: ['did:web:approver.example'],
      reversibility: 'irreversible',
      blastRadius: 'tenant',
      severity: 'high',
    },
    ...overrides,
  };
}

function mockFetch(status: number, body: string): AuthZenFetch {
  return vi.fn(async () => ({
    ok: status >= 200 && status < 300,
    status,
    text: async () => body,
  }));
}

describe('AuthZenPolicyEngine (OpenID AuthZEN 1.0)', () => {
  describe('buildAuthZenEvaluationRequest', () => {
    it('projects KYA-OS PolicyRequest into AuthZEN 1.0 subject/resource/action/context', () => {
      const built = buildAuthZenEvaluationRequest(makeRequest());
      expect(built).toEqual({
        subject: {
          type: 'agent',
          id: 'did:key:z6MkAgent1',
          properties: { responsibleParty: 'did:web:corp.example' },
        },
        resource: {
          type: 'mcp_namespace',
          id: 'payments',
        },
        action: {
          name: 'payments.transfer',
        },
        context: {
          delegatedScopes: ['payments:write'],
          budgetRemaining: 250,
          scopeMatched: true,
          humanApprovals: ['did:web:approver.example'],
          reversibility: 'irreversible',
          blastRadius: 'tenant',
          severity: 'high',
        },
      });
    });

    it('omits optional responsibleParty and budgetRemaining when absent and supports custom types', () => {
      const req = makeRequest({
        principal: { agentDid: 'did:key:z6MkAgent2' },
        context: {
          delegatedScopes: [],
          scopeMatched: true,
          humanApprovals: [],
          reversibility: 'reversible',
          blastRadius: 'record',
          severity: 'low',
        },
      });
      const built = buildAuthZenEvaluationRequest(req, {
        subjectType: 'workload',
        resourceType: 'tool_namespace',
      });
      expect(built.subject).toEqual({ type: 'workload', id: 'did:key:z6MkAgent2' });
      expect(built.resource).toEqual({ type: 'tool_namespace', id: 'payments' });
      expect(built.context).not.toHaveProperty('budgetRemaining');
    });
  });

  describe('configuration validation', () => {
    it('rejects invalid URLs, plain http by default, URL credentials, bad limits, and CR/LF headers', () => {
      const fetch = mockFetch(200, '{"decision":true}');
      expect(() => createAuthZenPolicyEngine({ endpoint: 'not a url', fetch })).toThrow(TypeError);
      expect(() => createAuthZenPolicyEngine({ endpoint: 'http://pdp.local/eval', fetch })).toThrow(TypeError);
      expect(() => createAuthZenPolicyEngine({ endpoint: 'https://user:pass@pdp.example/eval', fetch })).toThrow(TypeError);
      expect(() => createAuthZenPolicyEngine({ endpoint: 'https://pdp.example/eval', timeoutMs: 0, fetch })).toThrow(TypeError);
      expect(() => createAuthZenPolicyEngine({ endpoint: 'https://pdp.example/eval', maxResponseBytes: 1.5, fetch })).toThrow(TypeError);
      expect(() =>
        createAuthZenPolicyEngine({ endpoint: 'https://pdp.example/eval', headers: { 'X-Bad\r\n': '1' }, fetch }),
      ).toThrow(TypeError);
      expect(() =>
        createAuthZenPolicyEngine({ endpoint: 'https://pdp.example/eval', headers: { Authorization: 'Bearer a\nb' }, fetch }),
      ).toThrow(TypeError);
    });

    it('allows plain http when allowInsecureHttp is true', async () => {
      const fetch = mockFetch(200, '{"decision":true}');
      const engine = new AuthZenPolicyEngine({
        endpoint: 'http://127.0.0.1:8181/access/v1/evaluation',
        allowInsecureHttp: true,
        fetch,
      });
      expect(await engine.evaluate(makeRequest())).toEqual({ decision: 'allow' });
    });

    it('falls back to globalThis.fetch when fetch is omitted and throws if unavailable', () => {
      expect(() => createAuthZenPolicyEngine({ endpoint: 'https://pdp.example/eval' })).not.toThrow();
      const orig = globalThis.fetch;
      try {
        (globalThis as { fetch?: unknown }).fetch = undefined;
        expect(() => createAuthZenPolicyEngine({ endpoint: 'https://pdp.example/eval' })).toThrow(TypeError);
      } finally {
        globalThis.fetch = orig;
      }
    });
  });

  describe('evaluation semantics', () => {
    it('returns allow on literal decision:true and forwards custom headers without overwriting content-type/accept', async () => {
      const calls: Array<{ url: string; headers: Readonly<Record<string, string>>; body: string }> = [];
      const fetch: AuthZenFetch = async (url, init) => {
        calls.push({ url, headers: init.headers, body: init.body });
        return { ok: true, status: 200, text: async () => '{"decision":true}' };
      };
      const engine = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/access/v1/evaluation',
        headers: {
          Authorization: 'Bearer secret-token',
          'Content-Type': 'text/plain',
          Accept: '*/*',
        },
        mapRequest: (_req, base) => ({
          ...base,
          context: { ...base.context, tenant: 'acme' },
        }),
        fetch,
      });

      const decision = await engine.evaluate(makeRequest());
      expect(decision).toEqual({ decision: 'allow' });
      expect(calls).toHaveLength(1);
      expect(calls[0]!.url).toBe('https://pdp.example/access/v1/evaluation');
      expect(calls[0]!.headers).toEqual({
        Authorization: 'Bearer secret-token',
        'content-type': 'application/json',
        accept: 'application/json',
      });
      expect(JSON.parse(calls[0]!.body).context.tenant).toBe('acme');
    });

    it('denies locally without contacting PDP when scopeMatched is false by default', async () => {
      const fetch = mockFetch(200, '{"decision":true}');
      const engine = createAuthZenPolicyEngine({ endpoint: 'https://pdp.example/eval', fetch });
      const req = makeRequest({
        context: {
          delegatedScopes: [],
          scopeMatched: false,
          humanApprovals: [],
          reversibility: 'reversible',
          blastRadius: 'record',
          severity: 'low',
        },
      });
      expect(await engine.evaluate(req)).toEqual({ decision: 'deny', reason: 'scope_not_matched' });
      expect(fetch).not.toHaveBeenCalled();

      const delegatedToPdp = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        requireScopeMatch: false,
        fetch,
      });
      expect(await delegatedToPdp.evaluate(req)).toEqual({ decision: 'allow' });
      expect(fetch).toHaveBeenCalledTimes(1);
    });

    it('returns deny with sanitized context.reason or context.id or default reason on decision:false', async () => {
      const withReason = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        fetch: mockFetch(200, '{"decision":false,"context":{"reason":"budget\\nexceeded"}}'),
      });
      expect(await withReason.evaluate(makeRequest())).toEqual({
        decision: 'deny',
        reason: 'budget\uFFFDexceeded',
      });

      const withId = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        fetch: mockFetch(200, '{"decision":false,"context":{"id":"policy-42"}}'),
      });
      expect(await withId.evaluate(makeRequest())).toEqual({ decision: 'deny', reason: 'policy-42' });

      const bare = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        fetch: mockFetch(200, '{"decision":false}'),
      });
      expect(await bare.evaluate(makeRequest())).toEqual({ decision: 'deny', reason: 'authzen_pdp_denied' });
    });

    it('supports step_up context extension on decision:false and rejects malformed step_up fail-closed', async () => {
      const stepUpEngine = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        fetch: mockFetch(
          200,
          JSON.stringify({
            decision: false,
            context: {
              step_up: {
                quorum: { n: 2, approvers: ['did:web:cfo.example', 'did:web:cto.example'] },
                reason: 'dual_control_required',
              },
            },
          }),
        ),
      });
      expect(await stepUpEngine.evaluate(makeRequest())).toEqual({
        decision: 'step_up',
        quorum: { n: 2, approvers: ['did:web:cfo.example', 'did:web:cto.example'] },
        reason: 'dual_control_required',
      });

      const fallbackReasonStepUp = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        fetch: mockFetch(
          200,
          JSON.stringify({
            decision: false,
            context: {
              reason: 'approval_needed',
              step_up: { quorum: { n: 1, approvers: ['did:web:mgr.example'] } },
            },
          }),
        ),
      });
      expect(await fallbackReasonStepUp.evaluate(makeRequest())).toEqual({
        decision: 'step_up',
        quorum: { n: 1, approvers: ['did:web:mgr.example'] },
        reason: 'approval_needed',
      });

      const defaultReasonStepUp = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        fetch: mockFetch(
          200,
          JSON.stringify({
            decision: false,
            context: {
              step_up: { quorum: { n: 1, approvers: [] } },
            },
          }),
        ),
      });
      expect(await defaultReasonStepUp.evaluate(makeRequest())).toEqual({
        decision: 'step_up',
        quorum: { n: 1, approvers: [] },
        reason: 'authzen_pdp_step_up_required',
      });

      const invalidStepUp = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        fetch: mockFetch(
          200,
          JSON.stringify({
            decision: false,
            context: { step_up: { quorum: { n: 0, approvers: [''] } } },
          }),
        ),
      });
      expect(await invalidStepUp.evaluate(makeRequest())).toEqual({ decision: 'deny', reason: 'authzen_pdp_denied' });

      const nonObjectQuorum = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        fetch: mockFetch(200, JSON.stringify({ decision: false, context: { step_up: { quorum: null } } })),
      });
      expect(await nonObjectQuorum.evaluate(makeRequest())).toEqual({ decision: 'deny', reason: 'authzen_pdp_denied' });

      const badApprovers = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        fetch: mockFetch(200, JSON.stringify({ decision: false, context: { step_up: { quorum: { n: 1, approvers: [123] } } } })),
      });
      expect(await badApprovers.evaluate(makeRequest())).toEqual({ decision: 'deny', reason: 'authzen_pdp_denied' });
    });

    it('fails closed on HTTP errors, network failures, timeouts, oversized responses, duplicate keys, __proto__, and non-boolean decision', async () => {
      const httpErr = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        fetch: mockFetch(503, '{"decision":true}'),
      });
      expect(await httpErr.evaluate(makeRequest())).toEqual({ decision: 'deny', reason: 'authzen_pdp_http_error:503' });

      const netErr = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        fetch: async () => {
          throw new Error('ECONNREFUSED');
        },
      });
      expect(await netErr.evaluate(makeRequest())).toEqual({ decision: 'deny', reason: 'authzen_pdp_unavailable' });

      const timeoutEngine = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        timeoutMs: 15,
        fetch: (_url, init) =>
          new Promise((_resolve, reject) => {
            init.signal.addEventListener('abort', () => reject(new Error('aborted')));
          }),
      });
      expect(await timeoutEngine.evaluate(makeRequest())).toEqual({ decision: 'deny', reason: 'authzen_pdp_unavailable' });

      const oversized = createAuthZenPolicyEngine({
        endpoint: 'https://pdp.example/eval',
        maxResponseBytes: 16,
        fetch: mockFetch(200, '{"decision":true,"pad":"0123456789abcdef"}'),
      });
      expect(await oversized.evaluate(makeRequest())).toEqual({ decision: 'deny', reason: 'authzen_pdp_response_too_large' });

      for (const badBody of [
        'not json',
        '[]',
        '{"decision":"true"}',
        '{"decision":false,"decision":true}',
        '{"decision":true,"__proto__":{"polluted":true}}',
      ]) {
        const eng = createAuthZenPolicyEngine({
          endpoint: 'https://pdp.example/eval',
          fetch: mockFetch(200, badBody),
        });
        expect(await eng.evaluate(makeRequest())).toEqual({ decision: 'deny', reason: 'authzen_pdp_invalid_response' });
      }
    });
  });
});
