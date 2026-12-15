/** The question the terminal puts to the person about a grant of another issuer: it is taken back when the agent's time for it is up. */
import { describe, expect, it } from 'vitest';
import { createIssuerQuestions } from '../src/issuer-question.js';

const CHANGE = { server: 'did:web:shop.example', wallet: 'did:web:wallet.example', was: 'did:web:a.example', now: 'did:web:b.example' };

function attached() {
  const questions = createIssuerQuestions();
  const said: string[] = [];
  questions.attach((line) => void said.push(line));
  return { questions, said };
}

describe('a question the agent took back', () => {
  it('says that it ran out, is no longer waiting for a line, and leaves the next question to be shown and answered', async () => {
    const { questions, said } = attached();
    const stop = new AbortController();
    const first = questions.ask(CHANGE, stop.signal);
    stop.abort();
    expect(await first).toBe(false);
    expect(said.at(-1)).toContain('The question ran out');
    // The next line typed is a call, not an answer.
    expect(questions.answer('add_note {}')).toBe(false);
    const shown = said.length;
    const next = questions.ask({ ...CHANGE, now: 'did:web:c.example' }, new AbortController().signal);
    expect(said.length).toBeGreaterThan(shown);
    expect(questions.answer('yes')).toBe(true);
    expect(await next).toBe(true);
  });

  it('is not shown where its time is already up', async () => {
    const { questions, said } = attached();
    const stop = new AbortController();
    stop.abort();
    expect(await questions.ask(CHANGE, stop.signal)).toBe(false);
    expect(said).toEqual([]);
  });
});

describe('an answer', () => {
  it.each([['yes', true], ['YES', true], [' yes ', true], ['y', false], ['no', false], ['yes please', false]])('"%s" is %s', async (typed, taken) => {
    const { questions } = attached();
    const asked = questions.ask(CHANGE, new AbortController().signal);
    expect(questions.answer(typed)).toBe(true);
    expect(await asked).toBe(taken);
  });
});

describe('questions closed at the end of the lines', () => {
  it('answers a question that is waiting with no, and one that comes later with no at once, without showing it', async () => {
    const { questions, said } = attached();
    const waiting = questions.ask(CHANGE, new AbortController().signal);
    questions.close();
    expect(await waiting).toBe(false);
    const shown = said.length;
    expect(await questions.ask({ ...CHANGE, now: 'did:web:c.example' }, new AbortController().signal)).toBe(false);
    expect(said.length).toBe(shown);
  });
});
