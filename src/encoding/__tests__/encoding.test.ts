/** `@kya-os/mcp/encoding` exports the root's canonical JSON and base58, the same values, and nothing else. */
import { expect, it } from 'vitest';
import * as root from '../../index.js';
import * as encoding from '../index.js';

it("exports the root's canonicalizeJSON, base58Decode, base58Encode and MAX_BASE58_DECODE_LENGTH, and nothing else", () => {
  const names = ['MAX_BASE58_DECODE_LENGTH', 'base58Decode', 'base58Encode', 'canonicalizeJSON'] as const;
  expect(Object.keys(encoding).sort()).toEqual([...names]);
  for (const name of names) expect(encoding[name], name).toBe(root[name]);
});
