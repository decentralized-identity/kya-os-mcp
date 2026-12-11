/**
 * `@kya-os/mcp/providers` and `@kya-os/mcp/card` are documented import paths
 * for browsers and Cloudflare Workers (`workerd`). Node built-ins are loaded
 * lazily, and runtime paths must not require Node's global `Buffer`; this holds
 * both bundling and Buffer-less execution in place.
 */
import { describe, it, expect, vi } from 'vitest';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { canonicalPayloadBytes, computeRequestHash } from '../../card/proof/canonical.js';
import { createSafeFetch, fetchTransport } from '../../utils/safe-fetch.js';

describe('@kya-os/mcp/providers in a browser bundle', () => {
  it.each(['WebCryptoProvider', '*'])('bundles `export %s` for platform=browser', async (name) => {
    const entry = JSON.stringify(fileURLToPath(new URL('../index.ts', import.meta.url)));
    const contents = name === '*' ? `export * from ${entry};` : `export { ${name} } from ${entry};`;
    const result = await build({
      stdin: { contents, resolveDir: process.cwd(), loader: 'ts' },
      bundle: true,
      platform: 'browser',
      format: 'esm',
      write: false,
      logLevel: 'silent',
    }).then(
      () => 'ok',
      (e: { errors?: Array<{ text: string }> }) => (e.errors ?? []).map((x) => x.text).join('\n'),
    );
    expect(result).toBe('ok');
  });
});

describe('@kya-os/mcp/card and SafeFetch without Node Buffer', () => {
  it('bundles `@kya-os/mcp/card` for platform=browser with external node:*', async () => {
    const entry = JSON.stringify(fileURLToPath(new URL('../../card/index.ts', import.meta.url)));
    const result = await build({
      stdin: { contents: `export * from ${entry};`, resolveDir: process.cwd(), loader: 'ts' },
      bundle: true,
      platform: 'browser',
      format: 'esm',
      external: ['node:*'],
      write: false,
      logLevel: 'silent',
    }).then(
      () => 'ok',
      (e: { errors?: Array<{ text: string }> }) => (e.errors ?? []).map((x) => x.text).join('\n'),
    );
    expect(result).toBe('ok');
  });

  it('runs createSafeFetch (fetchTransport) and card proof canonicalization with globalThis.Buffer undefined', async () => {
    const originalBuffer = globalThis.Buffer;
    const bodyBytes = new TextEncoder().encode('{"ok":true,"msg":"hello-workerd"}');
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(bodyBytes, { status: 200, headers: { 'content-type': 'application/json' } }),
    );
    try {
      vi.stubGlobal('Buffer', undefined);
      const safeFetch = createSafeFetch({
        lookup: async () => [{ address: '93.184.216.34', family: 4 }],
        transport: fetchTransport,
      });
      const res = await safeFetch('https://agent.example/.well-known/kya-card.json');
      expect(res.ok).toBe(true);
      expect(await res.json()).toEqual({ ok: true, msg: 'hello-workerd' });

      const requestHash = await computeRequestHash({ method: 'tools/call', params: { name: 'ping' } });
      expect(requestHash).toMatch(/^sha-256=:[A-Za-z0-9+/=]+:$/);

      const payload = canonicalPayloadBytes({
        prf: 'org.kya-os/proof.v1',
        alg: 'EdDSA',
        did: 'did:web:agent.example',
        kid: 'did:web:agent.example#key-1',
        audience: 'https://mcp.example',
        nonce: 'n-1',
        created: 1700000000,
        expires: 1700000300,
        requestHash,
      });
      expect(new TextDecoder().decode(payload)).toContain('"prf":"org.kya-os/proof.v1"');
    } finally {
      vi.stubGlobal('Buffer', originalBuffer);
      fetchSpy.mockRestore();
    }
  });
});
