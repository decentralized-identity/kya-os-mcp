import { describe, expect, it } from 'vitest';
import { AGENT_ACCEPTS_HEADER, NARROWER_GRANT, agentAccepts } from '../index.js';

describe('what an agent says it accepts', () => {
  it.each<[string, string | null | undefined, boolean]>([
    ['the word alone', 'narrower-grant', true],
    ['the word among others, known or not', 'other-word , narrower-grant,later', true],
    ['the word in capitals', 'Narrower-Grant', true],
    ['another word', 'other-word', false],
    ['a longer word that holds it', 'no-narrower-grant', false],
    ['nothing', '', false],
    ['no header', null, false],
    ['no value', undefined, false],
  ])('is read from %s', (_what, value, accepts) => {
    expect(agentAccepts(value, NARROWER_GRANT)).toBe(accepts);
  });

  it('is said in a header of one name', () => {
    expect([AGENT_ACCEPTS_HEADER, NARROWER_GRANT]).toEqual(['KYA-OS-Agent-Accepts', 'narrower-grant']);
  });
});
