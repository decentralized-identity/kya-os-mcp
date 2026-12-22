/**
 * The agent's host: a terminal, where a chat with a model would be. You type the calls a model would
 * make, and read what a person would be told.
 *
 * Run it: `npm run example:wallet-agent`, from the root of the repository. With `-- --forget` it
 * deletes the agent's key and grants instead.
 */
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { GrantAgentError, readGrantCode, type CollectOutcome, type GrantAgentRequestOptions, type GrantApproval } from '@kya-os/mcp/agent';
import { startWalletAgent, type WalletAgent } from './agent.js';
import { KeystoreError, forget, systemKeystore } from './keystore.js';
import { PORT } from './server.js';
import { WALLET } from './wallet.js';

const EXAMPLE_CALL = 'add_note {"text":"hello"}';
/** What is typed to be asked once more for what was not allowed. */
const ASK_AGAIN = 'ask again';
const START_SERVER = 'npm run example:wallet-agent:server';
const FORGET = 'npm run example:wallet-agent -- --forget';

/** Where the agent's key is, after its name. */
const KEY_IS: Readonly<Record<WalletAgent['key'], string>> = {
  new: ". Its key is new, and is kept in this computer's keystore.",
  'as before': ", the same as last time. Its key is in this computer's keystore.",
  'in memory': '. This computer has no keystore the agent can use, so its key is gone when you stop it.',
};

export interface TerminalOptions {
  readonly serverUrl: string;
  /** What is typed, a line at a time. */
  readonly lines: AsyncIterable<string>;
  /** Shows the person a line. */
  readonly say: (line: string) => void;
}

/** Makes the calls that are typed, until there are no more and each has come to an end. */
export async function runTerminal(agent: WalletAgent, { serverUrl, lines, say }: TerminalOptions): Promise<void> {
  agent.questions.attach(say);
  const tools = await toolsOf(agent);
  say(`Your agent is ${agent.did}${KEY_IS[agent.key]}`);
  say(`The server at ${serverUrl} ${tools === undefined ? 'names its tools only to an agent that holds a grant. Call one you know' : `has these tools: ${tools.join(', ')}`}.`);
  say(`Type a tool's name, then its arguments as JSON: ${EXAMPLE_CALL}`);

  /** The links shown, by the wallet's id for each, with what the person comes to answer. */
  const answers = new Map<string, Promise<CollectOutcome>>();
  /** The approval of the last link shown, which a typed code is for. */
  let asking: GrantApproval | undefined;
  const calls = new Set<Promise<void>>();
  /** The last call that needed what you did not allow. */
  let leftOut: { readonly tool: string; readonly args: Record<string, unknown> } | undefined;

  async function call(tool: string, args: Record<string, unknown>, options?: GrantAgentRequestOptions): Promise<void> {
    const outcome = await agent.request({ method: 'tools/call', params: { name: tool, arguments: args } }, options);
    if (outcome.state === 'answered') {
      say(`${tool} answered${isError(outcome.result) ? ' with an error' : ''}: ${textOf(outcome.result)}`);
    } else if (outcome.state === 'refused' && outcome.unchecked) {
      say(`The server could not check your grant just now, so ${tool} did not run: ${outcome.reason ?? outcome.error}`);
      say('Your grant is kept. Type the line again in a moment. If the server cannot check it for five minutes, you get a new link.');
    } else if (outcome.state === 'refused') {
      say(`The server refused the grant, so ${tool} did not run: ${outcome.reason ?? outcome.error}`);
      say('The grant may have been stopped, or have ended. Type the line again. If the server still refuses it, you get a new link.');
    } else if (outcome.state === 'not-allowed') {
      leftOut = { tool, args };
      say(`You did not allow ${outcome.scopes.join(', ')}, so ${tool} did not run. Type "${ASK_AGAIN}" to be asked for it once more.`);
    } else if (outcome.state === 'approval-needed') {
      waitFor(outcome.approval, tool, args);
    }
  }

  /** Shows the link, once, and makes the call again when the person has approved. */
  function waitFor(approval: GrantApproval, tool: string, args: Record<string, unknown>): void {
    let answer = answers.get(approval.id);
    if (answer === undefined) {
      answer = agent.answerTo(approval);
      answers.set(approval.id, answer);
      asking = approval;
      say(`${tool} needs your approval. The server asks for: ${approval.scopes.join(', ')}`);
      say('Open this link, read what it asks for, and approve it with your passkey:');
      say(`  ${approval.url}`);
      say(`The link is open until ${timeOf(approval.expires)}. If the page shows you a code, type it here.`);
    } else {
      say(`${tool} waits for your answer to the same link.`);
    }
    follow(tool, answer.then(async (outcome) => {
      if (asking === approval) asking = undefined;
      if (outcome.state !== 'ended') {
        say(`You approved it. Calling ${tool} again, with your grant.`);
        return call(tool, args);
      }
      say(`${endedBecause(outcome.why, approval)} ${tool} did not run. Type the line again for a new link.`);
    }));
  }

  /** Keeps `work`, for `tool`, until it is done, and tells the person if it failed. */
  function follow(tool: string, work: Promise<void>): void {
    const told = work.catch((error: unknown) => whyNot(error, tool, serverUrl).forEach(say)).finally(() => calls.delete(told));
    calls.add(told);
  }

  async function takeCode(approval: GrantApproval, typed: string): Promise<void> {
    // The agent may ask you a question before it takes the grant. The call that waits for the approval says why it was not taken.
    const { state } = await approval.collect(typed).catch((error: unknown) => {
      if (error instanceof GrantAgentError && error.fault === 'issuer_changed') return { state: 'ended' as const };
      throw error;
    });
    if (state === 'code-wrong') say('The wallet says that is not the code. Read it again on the page, and type it here. After a few wrong codes the wallet closes the request.');
    if (state === 'waiting') say('You have not approved the request yet. Approve it on the page first, then type the code it shows you.');
  }

  for await (const line of lines) {
    const typed = line.trim();
    if (typed === '') continue;
    // A question the agent has asked is answered first, by the next line, whatever it is.
    if (agent.questions.answer(typed)) continue;
    // Before a code is looked for: these letters could be one.
    if (typed === ASK_AGAIN) {
      if (leftOut === undefined) {
        say('There is nothing to ask again.');
        continue;
      }
      const { tool, args } = leftOut;
      leftOut = undefined;
      const made = call(tool, args, { askAgain: true });
      follow(tool, made);
      await made.catch(() => undefined);
      continue;
    }
    const [tool = ''] = typed.split(/\s/, 1);
    const code = asking !== undefined && tools?.includes(tool) !== true && readGrantCode(typed) !== undefined;
    if (code) {
      // Not awaited: the line that answers a question of the agent is read while the code is being taken.
      follow('The code', takeCode(asking!, typed));
      continue;
    }
    if (tools !== undefined && !tools.includes(tool)) {
      say(`The server has no tool "${tool}"${asking === undefined ? '' : ', and that is no code of the wallet'}. Its tools: ${tools.join(', ')}`);
      continue;
    }
    const args = argumentsIn(typed.slice(tool.length));
    if (args === undefined) {
      say(`${tool} was not called: what follows its name is not a JSON object. Type it like this: ${EXAMPLE_CALL}`);
      continue;
    }
    const made = call(tool, args);
    follow(tool, made);
    await made.catch(() => undefined);
  }
  // No line can answer a question now, so the one that is open is no, and so is any that comes.
  agent.questions.close();
  if (calls.size > 0) say('Waiting for your answer to the link. Press Ctrl+C to stop the agent instead.');
  while (calls.size > 0) await Promise.all(calls);
}

/** What is typed at this terminal. It is read from the first call on: `readline` keeps no line for a reader that comes later. */
async function* typedLines(): AsyncGenerator<string> {
  yield* createInterface({ input: process.stdin });
}

/** The names of the server's tools, less the library's own, or `undefined` where it names them only to an agent with a grant. */
async function toolsOf(agent: WalletAgent): Promise<string[] | undefined> {
  const listed = await agent.request({ method: 'tools/list', params: {} });
  if (listed.state !== 'answered') return undefined;
  const { tools } = listed.result as { tools: { name: string }[] };
  return tools.map(({ name }) => name).filter((name) => name !== '_kyaos');
}

/** The arguments typed after a tool's name: a JSON object, or nothing. */
function argumentsIn(text: string): Record<string, unknown> | undefined {
  if (text.trim() === '') return {};
  try {
    const value: unknown = JSON.parse(text);
    return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

const isError = (result: unknown): boolean => (result as { isError?: boolean }).isError === true;
const textOf = (result: unknown): string =>
  ((result as { content?: { text?: string }[] }).content ?? []).map(({ text }) => text ?? '').join('\n');
const timeOf = (seconds: number): string => new Date(seconds * 1000).toLocaleTimeString();

/** Why a request is over, where the person did not approve it. */
function endedBecause(why: 'declined' | 'expired' | 'ended' | 'unknown', { expires }: GrantApproval): string {
  if (why === 'declined') return 'You declined the request.';
  if (why === 'expired') return `Nobody approved the request by ${timeOf(expires)}.`;
  if (why === 'ended') return 'The wallet closed the request, as it does after a few wrong codes.';
  return 'The wallet no longer knows the request.';
}

/** What to do about each fault, beside the library's own words for it. */
const NEXT: Readonly<Record<GrantAgentError['fault'], string>> = {
  server_unnamed: 'You were asked for nothing. Tell whoever runs the server.',
  server_elsewhere: 'You were asked for nothing. Check the address you gave the agent.',
  server_unavailable: 'You were asked for nothing. Type the line again in a moment.',
  request_missing: 'You were asked for nothing. Tell whoever runs the server.',
  request_invalid: 'You were asked for nothing. Tell whoever runs the server.',
  wallet_not_allowed: 'You were asked for nothing. This agent goes only to the wallet that src/wallet.ts names.',
  wallet_unavailable: 'Type the line again in a moment.',
  wallet_refused: 'You were asked for nothing. Type the line again for a new request.',
  grant_invalid: 'The agent did not keep it. Type the line again for a new link.',
  issuer_changed: 'The agent did not take it, and its code is spent. If the grant was yours, type the line again for a new link and answer yes when asked.',
};

/** Who could not do what, and what to do next, for a call of `tool` that came to nothing. */
export function whyNot(error: unknown, tool: string, serverUrl: string): string[] {
  if (error instanceof GrantAgentError) return [`${tool} did not run. ${error.message}.`.replace(/\.\.$/, '.'), NEXT[error.fault]];
  if (error instanceof KeystoreError) return [`${error.message}.`, `Delete it with: ${FORGET}. The next start then makes a new agent.`];
  if (error instanceof TypeError && error.message === 'fetch failed') {
    return [`No server answers at ${serverUrl}.`, `Check the address. The example's own server is started in another terminal, with: ${START_SERVER}`];
  }
  return [`The server at ${serverUrl} answered ${tool} with an error: ${error instanceof Error ? error.message : String(error)}`];
}

/** Deletes what the agent keeps, and says what came of it. */
async function forgetAgent(): Promise<string> {
  try {
    const keystore = await systemKeystore();
    if (keystore === undefined) return 'This computer has no keystore the agent can use, so there is nothing to delete.';
    await forget(keystore);
    return "The agent's key and grants are deleted from this computer's keystore. The next start makes a new agent.";
  } catch (error) {
    process.exitCode = 1;
    return `This computer's keystore did not delete the agent's key: ${error instanceof Error ? error.message : String(error)}`;
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const [serverUrl = `http://localhost:${PORT}/mcp`] = process.argv.slice(2);
  const say = (line: string): void => console.log(line);
  if (serverUrl === '--forget') {
    say(await forgetAgent());
  } else {
    try {
      const agent = await startWalletAgent({ serverUrl, wallet: WALLET, keystore: await systemKeystore() });
      await runTerminal(agent, { serverUrl, lines: typedLines(), say });
      await agent.close();
    } catch (error) {
      whyNot(error, 'the agent', serverUrl).forEach(say);
      process.exitCode = 1;
    }
  }
}
