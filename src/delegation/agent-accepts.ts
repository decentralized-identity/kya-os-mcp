/**
 * What an agent says it can take: to a wallet, in a header of the post that hands in a grant request
 * (REFERENCE-IMPLEMENTATION.md, "The agent's two calls"), and to a server, in the `params._meta` of a call
 * (`org.kya-os/agent-accepts`), which then may ask for more than the call needs. It is this library's own
 * and no specification names it. Either is a comma-separated list of words, so that a later one can stand beside the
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
/**
 * The agent reads version two of a grant request and carries what a person shows (./attestations-asked.ts).
 * It says so to a server on every call that brings no grant, since a server signs such a request for no other.
 */
export const ATTESTATIONS = 'attestations';

/** Whether `value`, as the header or the call's `_meta` gave it, has `word` in its list. */
export function agentAccepts(value: unknown, word: string): boolean {
  return typeof value === 'string' && value.toLowerCase().split(',').some((one) => one.trim() === word);
}
