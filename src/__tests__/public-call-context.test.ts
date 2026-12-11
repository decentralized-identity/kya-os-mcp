/**
 * A tool's author can name the type of the context their handler is given. `KyaOsCallContext` is a public type of the package's
 * entry points, beside `KyaOsToolHandler`, so a handler written apart from the call that wraps it is typed by it: its principal,
 * the wallet that admitted the root, and its authorization read as the gate hands them. Each test compiles code that imports
 * the entry point, with strict options, and expects no type error.
 */

import { describe, expect, it } from 'vitest';
import { typeErrors } from './utils/type-errors.js';

const AT = new URL('./public-call-context.usage.ts', import.meta.url);
const COMPILE_MS = 60_000;

/** A handler typed by the context, wrapped by the gate, and its fields read. */
const usage = (entry: string): string => `
  import type { KyaOsCallContext, KyaOsMiddleware } from '${entry}';

  declare const kyaos: KyaOsMiddleware;

  async function saveNote(args: Record<string, unknown>, sessionId?: string, context?: KyaOsCallContext) {
    const principal: { agentDid: string; responsibleParty?: string; wallet?: string } | undefined = context?.principal;
    const grantId: string | undefined = context?.authorization?.delegationRef;
    return { content: [{ type: 'text' as const, text: String(principal?.wallet ?? grantId ?? args['text'] ?? sessionId) }] };
  }

  export const handler = kyaos.wrapWithDelegation('save_note', { scopeId: 'notes:write' }, saveNote);
`;

describe('KyaOsCallContext is public', () => {
  it('is imported from the package root, and a handler typed by it compiles', () => {
    expect(typeErrors(usage('../index.js'), AT)).toBe('');
  }, COMPILE_MS);

  it('is imported from @kya-os/mcp/middleware, and a handler typed by it compiles', () => {
    expect(typeErrors(usage('../middleware/index.js'), AT)).toBe('');
  }, COMPILE_MS);
});
