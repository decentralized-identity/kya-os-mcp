/**
 * Whose grants an agent takes. The agent keeps the issuer of its first grant at the server it calls, and takes later grants of that issuer
 * alone: one of another issuer is put to the host, and refused unless the host says yes. The issuer is what a grant SAYS: the server checks
 * the signature on every call, and refuses a grant that names an issuer falsely. So the issuer is kept for good only once a call has been
 * taken under a grant of it, and a first issuer no call has taken is given up with its last grant, so a false first grant shuts no one out.
 */
import { logger } from '../logging/index.js';
import { GrantAgentError } from './grant-agent-error.js';
import type { IssuedGrant } from './held-grant.js';

/** What `onIssuerChange` is asked: a grant is of an issuer the agent has not had. The DIDs are what the grant says; the server checks it on every call. */
export interface IssuerChange {
  /** The DID of the server the grant is for. */
  readonly server: string;
  /** The wallet that gave it. */
  readonly wallet: string;
  /** The issuer of the agent's first grant, or `undefined` where it has none and this is its first. */
  readonly was: string | undefined;
  /** The issuer of this grant. */
  readonly now: string;
}

export interface IssuerKeeperOptions {
  /** The issuer the host gave. */
  readonly issuer: string | undefined;
  readonly onIssuerChange: ((change: IssuerChange, signal: AbortSignal) => boolean | Promise<boolean>) | undefined;
  /** How long the host has to answer, in milliseconds. */
  readonly answerMs: number;
  /** The grants the agent holds now. */
  readonly held: () => readonly IssuedGrant[];
  /** The DID of the server the agent calls, once it is known. */
  readonly server: () => string | undefined;
}

export interface IssuerKeeper {
  /** The issuer of the first grant, or `undefined` before the agent has one. */
  first(): string | undefined;
  /** Reads the first issuer from the grants the agent was given, once the server they are for is known. */
  settle(): void;
  /** Whether `grant` may be sent: it is of the first issuer. A grant of another is kept and never sent. */
  sends(grant: IssuedGrant): boolean;
  /** A call was taken under `grant`: where it is of the first issuer, that issuer is the first for good. */
  proves(grant: IssuedGrant): void;
  /** `grant` was dropped, and is no longer held. */
  dropped(grant: IssuedGrant): void;
  /** Takes `grant`, of `wallet`, if its issuer is the first or the host says yes: `hold` is then called, and its issuer is the first, together. Throws `issuer_changed` otherwise. */
  admit(grant: IssuedGrant, wallet: string, hold: () => void): Promise<void>;
}

export function createIssuerKeeper(options: IssuerKeeperOptions): IssuerKeeper {
  const { onIssuerChange, held, server } = options;
  /** The issuer of the agent's first grant at this server, or `undefined` before it has one. */
  let first: string | undefined = options.issuer;
  /** Whether `first` is certain: the host gave it, a call was taken under a grant of it, or the person said yes to it instead of another. */
  let proved = options.issuer !== undefined;
  /** The server whose grants `first` was read from, or `undefined` before it has been. */
  let settledFor: string | undefined;
  /** The issuers of the grants held for `at`, oldest first by the order of the list. */
  const issuersAt = (at: string): string[] => held().filter((grant) => grant.server === at).map((grant) => grant.issuer);

  /** The server the grants given are for: the one called, or, before that is known, the one all of them are for. */
  function serverOfGrants(): string | undefined {
    const grants = held();
    const at = grants[0]?.server;
    return server() ?? (grants.every((grant) => grant.server === at) ? at : undefined);
  }

  function settle(): void {
    const at = serverOfGrants();
    if (at === undefined || settledFor === at) return;
    settledFor = at;
    const issuers = issuersAt(at);
    first = options.issuer ?? issuers[0];
    if (issuers.some((issuer) => issuer !== first)) {
      logger.warn('[kya-os] Grants from other issuers are kept but will not be sent.');
    }
  }
  settle();

  /** Whether the host says yes to `change` in time: a throw, a late answer and anything but true are no. The host is told when its time is up. */
  async function accepted(change: IssuerChange): Promise<boolean> {
    if (!onIssuerChange) return false;
    const stop = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<boolean>((resolve) => {
      timer = setTimeout(() => {
        stop.abort();
        resolve(false);
      }, options.answerMs);
    });
    try {
      return (await Promise.race([onIssuerChange(change, stop.signal), late])) === true;
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    first() {
      settle();
      return first;
    },
    settle,
    sends: (grant) => grant.issuer === first,
    proves(grant) {
      if (grant.issuer === first) proved = true;
    },
    dropped(grant) {
      // A first issuer no call has taken is given up with its last grant, so that a false first grant does not shut out the right person.
      if (!proved && grant.issuer === first && !issuersAt(grant.server).includes(first)) first = undefined;
    },
    async admit(grant, wallet, hold) {
      settle();
      const now = grant.issuer;
      const was = first;
      let certain = proved;
      if (was !== now && (was !== undefined || onIssuerChange !== undefined)) {
        if (!(await accepted({ server: grant.server, wallet, was, now }))) {
          const expected = was === undefined ? '' : ` (expected ${was})`;
          throw new GrantAgentError('issuer_changed', `The grant is of the issuer ${now}${expected} and was not accepted, or not in time. Verify the issuer and approve a new request`);
        }
        // The person's word for another issuer than the first makes it certain. Their word for the very first grant does not: a call has to take it.
        if (was !== undefined) certain = true;
      }
      hold();
      first = now;
      proved = certain;
    },
  };
}
