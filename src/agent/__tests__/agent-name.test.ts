/** The name an agent states of itself, in the one form a wallet takes. */
import { describe, expect, it } from 'vitest';
import { AGENT_NAME_MAX, asAgentName } from '../agent-name.js';

describe('asAgentName', () => {
  it.each<[string, unknown, string | undefined]>([
    ['a plain name', 'Claude Code', 'Claude Code'],
    ['white space of any kind, and runs of it', '\t My \n\n agent  one ', 'My agent one'],
    ['a name that is not in NFC', 'Café', 'Café'],
    ['characters that hide or turn text', 'kya‮​.id⁦', 'kya.id'],
    ['controls, separators and private use', 'a\u0000b cd\u{f0000}e', 'abcde'],
    ['a no-break space, which is left out', 'a b', 'ab'],
    ['a lone surrogate', 'a\ud800b', 'ab'],
    ['tags', 'a\u{e0041}b', 'ab'],
    ['a name of another script', '代理 \u{1f916}', '代理 \u{1f916}'],
    ['nothing that can be shown', ' ​\u0007 ', undefined],
    ['an empty name', '', undefined],
    ['a number', 7, undefined],
    ['nothing', undefined, undefined],
  ])('makes %s into a name a wallet takes', (_what, given, made) => {
    expect(asAgentName(given)).toBe(made);
  });

  it('cuts at 64 characters, never inside one, and leaves no space at the cut', () => {
    expect(AGENT_NAME_MAX).toBe(64);
    expect(asAgentName('\u{1f916}'.repeat(70))).toBe('\u{1f916}'.repeat(64));
    expect(asAgentName(`${'a'.repeat(63)} b`)).toBe('a'.repeat(63));
  });

  it('makes of a name it made the same name', () => {
    const made = asAgentName('  Café ‮ agent  ')!;
    expect(asAgentName(made)).toBe(made);
  });
});
