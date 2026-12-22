/**
 * What an agent tells a wallet it can take, in a header of the post that hands in a grant request
 * (REFERENCE-IMPLEMENTATION.md, "The agent's two calls"). It is this library's own and no specification
 * names it. The header is a comma-separated list of words, so that a later one can stand beside the
 * first, and a wallet ignores a word it does not know, as a wallet that knows no such header ignores it.
 *
 * It is a header and not a member of the body because a wallet may refuse a body with a member it does
 * not know. The agent's proof does not cover it: a false word has the person offered a grant that agent
 * then refuses, and gives nobody more.
 */

/** The header an agent sends beside a grant request. */
export const AGENT_ACCEPTS_HEADER = 'KYA-OS-Agent-Accepts';
/** The agent holds a grant that gives fewer scopes than its request asks. */
export const NARROWER_GRANT = 'narrower-grant';

/** Whether the header's `value` has `word` in its list. */
export function agentAccepts(value: string | null | undefined, word: string): boolean {
  return (value ?? '').toLowerCase().split(',').some((one) => one.trim() === word);
}
