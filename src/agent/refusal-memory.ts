/**
 * What an agent remembers of the refusals of its server, by which it decides whether to keep to a grant or to
 * have the person asked for another: a refusal may pass, and the person should not be asked for nothing. It
 * keeps three things apart: the refusals of a grant itself; those of what a person showed with it, for each tool
 * by itself, since what one tool takes another may not; and those of a grant the server keeps. It holds nothing
 * past the process, and a clock that was set back starts a wait anew.
 */

import type { IssuedGrant } from './held-grant.js';
import { ATTESTATION_REQUIRED, type GrantRefusal } from './server-answer.js';

/** How long the agent keeps to a grant the server says it could not check, the agent's or one the server keeps, in milliseconds, before the person is asked for another. */
const UNCHECKED_FOR_MS = 300_000;

/**
 * How long after its first refusal a grant the server never took a call under is tried again before the person is asked for another, in milliseconds. A
 * server that read the DID document just before the key that signed the grant was added to it reads it anew within this time.
 */
const NEW_GRANT_FOR_MS = 30_000;

/** When the server first refused each grant it has checked and not taken since, and when it first said that it could not check one it has taken no call under since. */
type Refusals = Record<'refusedAt' | 'uncheckedAt', WeakMap<IssuedGrant, number>>;
const refusals = (): Refusals => ({ refusedAt: new WeakMap(), uncheckedAt: new WeakMap() });

/** How many milliseconds have passed since `since` first took `key`: none the first time, and none where the clock was set back, which starts anew. */
function waited<Key>(since: { get(key: Key): number | undefined; set(key: Key, at: number): unknown }, key: Key): number {
  const now = Date.now();
  const first = since.get(key);
  if (first !== undefined && first <= now) return now - first;
  since.set(key, now);
  return 0;
}

/** The key of the scopes a call needs. */
const keyOf = (scopes: readonly string[]): string => scopes.join(' ');

export interface RefusalMemory {
  /** The tool, or other method, `named` was found to ask what a person shows, or to ask for nothing. */
  asksToShow(named: string, asks: boolean): void;
  /** Of `grants`, those a call of `named` may go with, the first whose showing it has not refused. */
  notRefused(grants: readonly IssuedGrant[], named: string): IssuedGrant | undefined;
  /** The one of `grants` to call `named` with: where it asks for a showing, one that came with one, and first of those one it has not refused. */
  choose(grants: readonly IssuedGrant[], named: string): IssuedGrant | undefined;
  /** A call of `named` under `grant` was not refused. It ran where `ran`: a call that never reached the server proves nothing. */
  passed(grant: IssuedGrant, named: string, ran: boolean): void;
  /**
   * What `refusal` of a call of `named` under `grant` means: `unshown` where nothing was shown with it, so the person has not been
   * asked yet; `wait` where the host is told and the grant is tried again; and `over` where the person is to be asked for another, as the
   * host may have done sooner with `again`.
   */
  refused(grant: IssuedGrant, named: string, refusal: GrantRefusal, again: boolean): 'unshown' | 'wait' | 'over';
  /** The server gave another answer to a call that needs `scopes` than that it could not check a grant it keeps for them. */
  keptChecked(scopes: readonly string[]): void;
  /** The server could not check a grant it keeps for `scopes`: whether nobody is to be asked anew yet. */
  keptWaits(scopes: readonly string[]): boolean;
}

/** The memory of an agent that was given the grants `given`, which the server may have taken a call under. */
export function createRefusalMemory(given: readonly IssuedGrant[]): RefusalMemory {
  const ofGrants = refusals();
  /** The tools, or other methods, that were found to ask what a person shows, each with its refusals of what was shown with each grant. */
  const ofShowings = new Map<string, Refusals>();
  /** The grants the server has taken a call under, and those the agent was given, which it may have. */
  const usedBefore = new WeakSet<IssuedGrant>(given);
  /** By the scopes a call needs, when the server first said that it could not check a grant it keeps for them, with no other answer to a call that needs them since. */
  const keptUncheckedAt = new Map<string, number>();

  function asksToShow(named: string, asks: boolean): void {
    if (!asks) ofShowings.delete(named);
    else if (!ofShowings.has(named)) ofShowings.set(named, refusals());
  }
  const mayGo = (grants: readonly IssuedGrant[], named: string): readonly IssuedGrant[] =>
    ofShowings.has(named) ? grants.filter(({ showing }) => showing !== undefined) : grants;
  const notRefused = (grants: readonly IssuedGrant[], named: string): IssuedGrant | undefined =>
    mayGo(grants, named).find((grant) => !ofShowings.get(named)?.refusedAt.has(grant));

  return {
    asksToShow,
    notRefused,
    choose: (grants, named) => notRefused(grants, named) ?? mayGo(grants, named)[0],
    passed(grant, named, ran) {
      for (const { refusedAt, uncheckedAt } of [ofGrants, ofShowings.get(named) ?? ofGrants]) {
        refusedAt.delete(grant);
        if (ran) uncheckedAt.delete(grant);
      }
      if (ran) usedBefore.add(grant);
    },
    refused(grant, named, { error, unchecked }, again) {
      const ofShowing = error === ATTESTATION_REQUIRED;
      if (ofShowing) asksToShow(named, true);
      if (ofShowing && grant.showing === undefined) return 'unshown';
      const { refusedAt, uncheckedAt } = ofShowing ? ofShowings.get(named)! : ofGrants;
      if (unchecked) return waited(uncheckedAt, grant) < UNCHECKED_FOR_MS && !again ? 'wait' : 'over';
      const first = !refusedAt.has(grant);
      const isNew = waited(refusedAt, grant) < NEW_GRANT_FOR_MS && !usedBefore.has(grant);
      return first || (isNew && !again) ? 'wait' : 'over';
    },
    keptChecked: (scopes) => void keptUncheckedAt.delete(keyOf(scopes)),
    keptWaits: (scopes) => waited(keptUncheckedAt, keyOf(scopes)) < UNCHECKED_FOR_MS,
  };
}
