/**
 * The question the agent puts to the person when a grant is of another issuer than the first it took. It is asked at the terminal, in the same
 * lines the person types their calls in, and only "yes" is a yes.
 */
import type { IssuerChange } from '@kya-os/mcp/agent';

export interface IssuerQuestions {
  /** The agent's `onIssuerChange`: says the question and waits for the person's next line, or for the agent to say its time is up. Before a terminal is attached, the answer is no. */
  readonly ask: (change: IssuerChange, signal: AbortSignal) => Promise<boolean>;
  /** Where the questions are said. */
  attach(say: (line: string) => void): void;
  /** Ends the questions: the one waiting is no, and so is any that comes later, without being shown. For when no line can answer one any more. */
  close(): void;
  /** Takes `line` as the answer if a question is waiting, and says whether it did. */
  answer(line: string): boolean;
}

export function createIssuerQuestions(): IssuerQuestions {
  let say: ((line: string) => void) | undefined;
  let waiting: ((yes: boolean) => void) | undefined;
  let closed = false;
  return {
    close() {
      closed = true;
      waiting?.(false);
      waiting = undefined;
    },
    attach: (to) => void (say = to),
    answer(line) {
      if (waiting === undefined) return false;
      const resolve = waiting;
      waiting = undefined;
      resolve(/^yes$/i.test(line.trim()));
      return true;
    },
    ask({ server, wallet, was, now }, signal) {
      if (say === undefined) return Promise.resolve(false);
      if (was === undefined) {
        // The first grant is taken. The person is shown who it says it is from, to compare with their wallet.
        say(`The grant is issued as ${now}, by ${wallet}, for ${server}. This agent takes later grants only of that issuer.`);
        return Promise.resolve(true);
      }
      if (closed || waiting !== undefined || signal.aborted) return Promise.resolve(false);
      say(`This agent first took a grant issued as ${was}. A new grant is issued as ${now}, by ${wallet}, for ${server}.`);
      say('If you changed wallet or recovered one, and that is your new DID, the agent can take it, and will take grants of it from now on.');
      say(`If you did not, answer no: someone else may have answered the request. Take a grant issued as ${now}? Type yes to take it. Anything else is no.`);
      return new Promise<boolean>((resolve) => {
        const answered = (yes: boolean): void => {
          signal.removeEventListener('abort', ranOut);
          resolve(yes);
        };
        const ranOut = (): void => {
          // The agent took its time back: the line typed next is a call again, and the grant is not taken.
          if (waiting === answered) waiting = undefined;
          say?.(`The question ran out, so the grant issued as ${now} was not taken. Type the line again for a new link.`);
          resolve(false);
        };
        waiting = answered;
        signal.addEventListener('abort', ranOut, { once: true });
      });
    },
  };
}
