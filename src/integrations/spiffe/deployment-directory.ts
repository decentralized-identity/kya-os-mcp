/**
 * Deployments looked up in both directions: the workloads an agent runs as, and the agents that
 * run as a workload, from a directory that is believed in nothing it answers until it is verified.
 */

import { reportedFailure } from '../../delegation/did-resolution-failure.js';
import type { DIDResolver } from '../../delegation/index.js';
import { MAX_DEADLINE_MS, deadlineOption, openBudget, within, type Budget } from '../../utils/bounded-wait.js';
import type { Sha256Digest } from '../../utils/digest.js';
import { methodsOption } from '../../utils/function-option.js';
import { A_NAME, MAX_NAME_LENGTH, isName, isRecord } from '../../utils/guards.js';
import type { RefusalCode } from '../../utils/refusal.js';
import {
  verifierSettings,
  verifyAgentDeployment,
  type AgentDeploymentVerifyOptions,
  type VerifiedAgentDeployment,
} from './deployment.js';

/** How long a directory is waited for unless the caller sets another, in milliseconds. */
export const DEFAULT_DIRECTORY_WAIT_MS = 5_000;

/**
 * Where deployment credentials are looked up: a registry, a gateway's own index, a cache. It is
 * asked by agent and by workload, and what it answers is a claim, verified before it is believed.
 * A directory that answers over HTTP follows no redirect and reads no answer reached through one,
 * as the package's own requests do: a redirect would send the agent or workload asked about to an
 * origin nobody configured, and that origin, which can withhold every deployment, would answer in
 * the directory's place.
 */
export interface AgentDeploymentDirectory {
  /** The deployment credentials on file for an agent DID. */
  byAgent(agent: string): readonly unknown[] | Promise<readonly unknown[]>;
  /** The deployment credentials on file for a SPIFFE ID. */
  byWorkload(spiffeId: string): readonly unknown[] | Promise<readonly unknown[]>;
}

/**
 * The most answers of a directory that are looked at for one question. An agent runs as a handful
 * of workloads and a workload runs a handful of agents, so a longer answer is not a better one,
 * and each answer costs a signature check.
 */
export const MAX_DIRECTORY_ANSWERS = 64;

/**
 * How many waits of `keyWaitMs` the DIDs one question resolves share, one allowance counted from
 * when the directory's answers begin to be checked. Each DID has a wait of its own as well, so an
 * issuer that does not answer costs one wait however many answers name it, and up to seven such
 * issuers leave room for the issuer whose deployment is there. An agent's deployments are issued
 * by its own accountable entity, and a workload's by those accepted for one trust domain, so a
 * question is not expected to name more than a few.
 */
export const MAX_DIRECTORY_ISSUER_WAITS = 8;

/**
 * What a lookup is asked: one side of a deployment, an agent or a workload, and the agent's
 * Responsible Party where the caller names it, which every answer is then held to, as
 * `expect.responsibleParty` holds a credential ({@link verifyAgentDeployment}).
 */
type DeploymentQuery = { agent: string; responsibleParty?: string } | { workload: string; responsibleParty?: string };

/**
 * The question a lookup is asked: exactly one of an agent and a workload, by a name, and the
 * agent's Responsible Party, by a name, where it is given.
 *
 * @throws {TypeError} when it names neither side, both, or one by anything but a non-empty name of
 *   no more than {@link MAX_NAME_LENGTH} characters, or gives a `responsibleParty` that is not such
 *   a name. A side left out would be no side compared, and every deployment the directory answered
 *   would be taken.
 */
function questionOption(query: unknown): DeploymentQuery {
  const { agent, workload, responsibleParty } = isRecord(query) ? query : {};
  let side: { agent: string } | { workload: string };
  if (isName(agent) && workload === undefined) side = { agent };
  else if (isName(workload) && agent === undefined) side = { workload };
  else {
    throw new TypeError(
      `query must name one side of a deployment, an agent or a workload, by a non-empty name of no more than ${MAX_NAME_LENGTH} characters`,
    );
  }
  if (responsibleParty === undefined) return side;
  if (!isName(responsibleParty)) throw new TypeError(`query.responsibleParty must be ${A_NAME}`);
  return { ...side, responsibleParty };
}

/**
 * A resolver for one question: each DID resolved at most once, whatever it answered, and read anew
 * at most once, where `given` can read one anew, each on a wait of `keyWaitMs` of its own and within
 * the question's `budget`. The waits it opens are added to `waits`, to be closed with the question.
 * It reports the failure `given` reports for a DID, so a proof check tells a host that could not be
 * read from a DID that has no document.
 */
function resolverForQuestion(given: DIDResolver, keyWaitMs: number, budget: Budget, waits: Budget[]): DIDResolver {
  /** `ask`, asked once for each DID, on a wait of its own. */
  const once = (ask: DIDResolver['resolve']): DIDResolver['resolve'] => {
    const answers = new Map<string, ReturnType<DIDResolver['resolve']>>();
    return (did) => {
      let answer = answers.get(did);
      if (answer === undefined) {
        answer = budget.within(() => {
          const own = openBudget(keyWaitMs);
          waits.push(own);
          return own.within(() => ask(did));
        });
        answers.set(did, answer);
      }
      return answer;
    };
  };
  const { resolveAnew } = given;
  return {
    resolve: once((did) => given.resolve(did)),
    ...(typeof resolveAnew === 'function' ? { resolveAnew: once((did) => resolveAnew.call(given, did)) } : {}),
    lastFailure: (did) => reportedFailure(given, did),
  };
}

/**
 * Resolve the workloads an agent is deployed as, or the agents deployed as a workload: the
 * verified deployment credentials for one side of the pairing. An answer that fails verification,
 * or that answers a question other than the one asked, is dropped. So a directory can withhold a
 * deployment, and cannot plant one that the relying party's own lookups would not believe: each
 * answer is held to the issuers believed for its workload's trust domain, and, where the query
 * names the agent's Responsible Party (`responsibleParty`), to that party, as
 * `expect.responsibleParty` holds a credential ({@link verifyAgentDeployment}). Without one named,
 * any issuer the relying party believes for the workload's trust domain is believed about any
 * agent, so a directory can answer one tenant's statement about another tenant's agent, and such a
 * result carries no `responsibleParty` and no `registration`. A caller that knows the Responsible
 * Party, the root issuer of the agent's delegation chain, names it.
 *
 * A directory that throws, answers with something that is not a list, or has not answered after
 * `directoryWaitMs` (default {@link DEFAULT_DIRECTORY_WAIT_MS}) has answered nothing. So has a DID resolver that cannot be reached, for the answers it was asked
 * about. An empty answer is therefore no proof that an agent runs nowhere: it is what this lookup
 * could verify, and it is for finding a pairing, while the enforcement point verifies the
 * credential a call presents.
 *
 * The answers are checked one at a time and only the first {@link MAX_DIRECTORY_ANSWERS} are
 * looked at, so what a directory answers decides neither how much is held in memory nor how many
 * DIDs are resolved at once. The rest are dropped unchecked. The same credential answered twice is one deployment. Each issuer's
 * DID is resolved at most once for the question, and waited for no longer than `keyWaitMs`: an
 * issuer that does not answer costs the question one wait, and every later answer naming it is
 * dropped at once, so one slow issuer named first hides no deployment named after it. The DIDs
 * resolved share {@link MAX_DIRECTORY_ISSUER_WAITS} waits of `keyWaitMs`, counted together from
 * when the directory's answers begin to be checked: once those are spent, no other DID is
 * resolved, and an answer whose issuer was not is dropped. So a question waits no longer than
 * `directoryWaitMs` and eight waits of `keyWaitMs` together, besides the time its signature checks
 * take, however many answers name issuers that do not answer. A list that throws when it is read is
 * a directory that failed, and an answer that throws when it is read is dropped.
 *
 * Whether a deployment still stands is not answered here. Its status is a question about now,
 * which a reader of its status lists answers.
 *
 * @throws {TypeError} when `query` does not name exactly one side by a name, or gives a
 *   `responsibleParty` that is not a name, `directory` has no
 *   `byAgent` and `byWorkload` functions, `didResolver` has no `resolve` function, or `accepted` is
 *   not a function or is an async or generator function. The directory is not asked.
 * @throws {RangeError} when `clockToleranceSec` is not a length of time within its bound, or
 *   `keyWaitMs` or `directoryWaitMs` is not a wait of one millisecond or more a timer can keep.
 */
export async function resolveAgentDeployments(
  query: DeploymentQuery,
  directory: AgentDeploymentDirectory,
  options: DeploymentLookupOptions,
): Promise<VerifiedAgentDeployment[]> {
  return (await lookUpAgentDeployments(query, directory, options)).deployments;
}

/** What {@link resolveAgentDeployments} is given beside the question and the directory. */
type DeploymentLookupOptions = Omit<AgentDeploymentVerifyOptions, 'expect'> & {
  /** How long the directory is waited for, in milliseconds, one or more (default {@link DEFAULT_DIRECTORY_WAIT_MS}). */
  directoryWaitMs?: number;
};

/**
 * What a lookup found: the deployments that verified, and, where something kept the lookup from
 * checking all it was answered, the code of the first such fault. A fault is the directory failing,
 * the directory answering more than {@link MAX_DIRECTORY_ANSWERS}, past which nothing is checked
 * (`runtime_error`), or an answer dropped as `unavailable`: its issuer's DID document, a lookup of
 * whom to believe or the time to check it could not be had. A deployment that fault kept from being checked may have
 * been one the question was about, so a caller that must know there is none reads it as a fault
 * that may pass.
 */
export interface DeploymentLookup {
  deployments: VerifiedAgentDeployment[];
  fault?: RefusalCode;
}

/**
 * {@link resolveAgentDeployments}, saying as well what kept it from checking everything it was
 * answered ({@link DeploymentLookup}). For the library's own callers.
 *
 * @throws as {@link resolveAgentDeployments} does.
 */
export async function lookUpAgentDeployments(
  query: DeploymentQuery,
  directory: AgentDeploymentDirectory,
  options: DeploymentLookupOptions,
): Promise<DeploymentLookup> {
  const expect = questionOption(query);
  methodsOption('directory', directory, ['byAgent', 'byWorkload']);
  const { keyWaitMs } = verifierSettings(options);
  const directoryWaitMs = deadlineOption('directoryWaitMs', options.directoryWaitMs, DEFAULT_DIRECTORY_WAIT_MS, { least: 1 });
  let answered: unknown;
  try {
    answered = await within(() => ('agent' in expect ? directory.byAgent(expect.agent) : directory.byWorkload(expect.workload)), directoryWaitMs);
  } catch {
    return { deployments: [], fault: 'runtime_error' };
  }
  // The list is read once, and no further than the answers looked at.
  let candidates: unknown[];
  let fault: RefusalCode | undefined;
  try {
    if (!Array.isArray(answered)) return { deployments: [], fault: 'runtime_error' };
    const list: unknown[] = answered;
    const { length } = list;
    candidates = Array.from({ length: Math.min(length, MAX_DIRECTORY_ANSWERS) }, (_, index) => list[index]);
    // An answer past those looked at was not checked, and may have been the one the question was about.
    if (length > MAX_DIRECTORY_ANSWERS) fault = 'runtime_error';
  } catch {
    return { deployments: [], fault: 'runtime_error' };
  }
  const budget = openBudget(Math.min(MAX_DIRECTORY_ISSUER_WAITS * keyWaitMs, MAX_DEADLINE_MS));
  const waits = [budget];
  const didResolver = resolverForQuestion(options.didResolver, keyWaitMs, budget, waits);
  const deployments = new Map<Sha256Digest, VerifiedAgentDeployment>();
  try {
    for (const candidate of candidates) {
      const result = await verifyAgentDeployment(candidate, { ...options, didResolver, expect });
      if (result.ok) deployments.set(result.deployment.digest, result.deployment);
      else if (result.reason === 'unavailable') fault ??= result.code;
    }
  } finally {
    for (const wait of waits) wait.close();
  }
  return { deployments: [...deployments.values()], ...(fault !== undefined ? { fault } : {}) };
}
