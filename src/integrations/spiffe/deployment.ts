/**
 * The agent deployment credential: a Responsible Party's statement that one of its agents runs as
 * a given workload.
 *
 * It binds the three identifiers an organization tracks for an agent: the accountable entity (the
 * credential's `issuer`), the agent DID (its subject) and the SPIFFE ID the agent is deployed
 * under. One signature covers all three, so each resolves to the other two from this credential
 * alone, and nobody but its issuer can change the pairing it states. A registry stores and indexes
 * it; nothing has to trust the registry to read it.
 *
 * It carries two lifecycles, each in its own status entries:
 *
 * - `credentialStatus` is the deployment's. Suspending it stops this agent on this workload and
 *   is reversible. Revoking it ends the pairing, which is how an agent is remapped: the old
 *   credential is revoked and a new one names the new workload.
 * - `credentialSubject.registration.status` is the agent's own: where the party that registered
 *   the agent records it as active, suspended or retired. Every deployment of one agent names the
 *   same entries, so one bit stops the agent everywhere it runs. A verifier reports them only from
 *   a credential whose issuer is the agent's Responsible Party, and only where the relying party
 *   names that party (`expect.responsibleParty`, or the `responsibleParty` of a lookup), so nobody
 *   else chooses which list an agent's lifecycle is read from. Of a deployment issuer's credential,
 *   or of one that nothing held to the agent's Responsible Party, it reports none.
 *
 * Neither touches any delegation the agent holds.
 *
 * What it does not say is that the workload is running, or that whoever presents it is that
 * workload or that agent. Those are the SVID and the agent's own signature on the request, and
 * the party that sees all three arrive together is the enforcement point. It needs no one to
 * vouch for the pairing: it checks the SVID against the platform's bundle, the request signature
 * against the agent's key, and this credential against the accountable entity's.
 *
 * A relying party names the accountable entities it accepts for each trust domain
 * ({@link DeploymentTrust}). Anyone can sign a statement that an agent runs as some workload; only
 * an issuer the relying party believes for the workload's trust domain is believed about it. The
 * credential itself says nothing a verifier can check about whose agent it names, so which agents
 * an issuer may speak for is held only where the relying party names the agent's Responsible Party
 * (`expect.responsibleParty`): the credential is then believed from that party, where it is
 * accepted for the trust domain, or from a deployment issuer believed for the trust domain on that
 * accepted party's behalf, and the result names the party as its `responsibleParty`. Without one
 * named, any issuer the relying party believes for the workload's trust domain is believed about
 * any agent, one tenant of a shared trust domain about another tenant's agents included, and the
 * result carries no `responsibleParty` and no `registration`. Where another party runs the
 * workload, the relying party names it as a deployment issuer of the trust domain
 * (`deploymentIssuers`): its credential is taken for an agent of an accepted Responsible Party, it
 * keeps the lists the deployment's status entries name, and the chain stays rooted at the
 * Responsible Party.
 *
 * The KYA-OS workload identity profile, SPEC-WORKLOAD.md, specifies the credential, its vocabulary
 * ({@link WORKLOAD_CONTEXT}) and who is believed about it.
 */

import * as z from 'zod';
import { signEddsaJcs2022 } from '../../card/data-integrity.js';
import { Did, type ProofSigner } from '../../card/index.js';
import type { DIDResolver } from '../../delegation/index.js';
import { deadlineOption } from '../../utils/bounded-wait.js';
import type { Sha256Digest } from '../../utils/digest.js';
import { clockToleranceOption } from '../../utils/clock-tolerance.js';
import { atOnceOption, functionOption } from '../../utils/function-option.js';
import { datingInstant, isInstant, readClock } from '../../utils/instant.js';
import { letGoOf } from '../../utils/maybe-promise.js';
import { PROTO_MEMBER_REFUSAL } from '../../utils/proto-member.js';
import { isTransientRefusal } from '../../refusal-codes.js';
import { coded, type Coded, type RefusalCode } from '../../utils/refusal.js';
import { parseDateTime } from '../../utils/rfc3339.js';
import { sameValue } from '../../utils/same-value.js';
import { parseWorkloadId, type SpiffeId } from '../../utils/spiffe-id.js';
import { windowBreach, type WindowBreach } from '../../utils/validity-window.js';
import { documentDigest } from './digest.js';
import {
  CREDENTIALS_CONTEXT,
  DEFAULT_CLOCK_TOLERANCE_SEC,
  InstantSchema,
  MAX_DOCUMENT_DEPTH,
  MAX_DOCUMENT_WEIGHT,
  MAX_STATUS_ENTRIES,
  ProofSchema,
  StatusEntrySchema,
  WORKLOAD_CONTEXT,
  WorkloadContextSchema,
  credentialType,
  expectationOption,
  proofFormVerdict,
  proofVerdict,
  readSignedDocument,
  type StatusEntry,
} from './signed-document.js';

/** The credential's second `type`, after `VerifiableCredential`. */
export const AGENT_DEPLOYMENT_TYPE = 'AgentDeploymentCredential';
/** How long the DID resolver is waited for unless the caller sets another, in milliseconds. */
export const DEFAULT_DEPLOYMENT_KEY_WAIT_MS = 5_000;
/**
 * The `_meta` key a deployment credential rides under when a request carries it. A caller need not
 * carry one on every call: the credential is durable, so a gateway that has seen it, or fetched it
 * from the registry, keeps it by agent and workload and verifies the copy it holds.
 *
 * SPEC-WORKLOAD.md §7.1 specifies the key, and SPEC-ENTITY-CARD.md §14.1 registers it.
 */
export const KYA_OS_DEPLOYMENT_META_KEY = 'org.kya-os/deployment';

/** A SPIFFE ID of a workload, in its one accepted spelling. */
export const WorkloadIdSchema = z.string().refine((value) => parseWorkloadId(value) !== undefined, {
  message: 'must be the SPIFFE ID of a workload',
});

export const AgentDeploymentCredentialSchema = z.object({
  '@context': WorkloadContextSchema,
  id: z.string().min(1),
  type: credentialType(AGENT_DEPLOYMENT_TYPE),
  /** The Responsible Party: the entity accountable for the agent. */
  issuer: Did,
  validFrom: InstantSchema,
  validUntil: InstantSchema.optional(),
  credentialSubject: z.object({
    /** The agent. */
    id: Did,
    workload: z.object({ spiffeId: WorkloadIdSchema }),
    /** The agent's own lifecycle: the status entries of its registration. */
    registration: z.object({ status: z.array(StatusEntrySchema).min(1).max(MAX_STATUS_ENTRIES) }).optional(),
  }),
  /** Each entry is a status list a relying party reads, so there are only so many. */
  credentialStatus: z.array(StatusEntrySchema).max(MAX_STATUS_ENTRIES).optional(),
  proof: ProofSchema,
});
export type AgentDeploymentCredential = z.infer<typeof AgentDeploymentCredentialSchema>;
const UnsignedDeploymentSchema = AgentDeploymentCredentialSchema.omit({ proof: true });

/** What a Responsible Party states when it deploys an agent. */
export interface AgentDeploymentInput {
  /** The agent's DID. */
  agent: string;
  /** The SPIFFE ID the agent runs as. */
  workload: string;
  /** The credential's `id` (default: a fresh `urn:uuid`). */
  id?: string;
  /** Epoch milliseconds the deployment starts (default: now): an instant a date can hold. */
  validFrom?: number;
  /** Epoch milliseconds the deployment ends, when it has an end: an instant a date can hold. */
  validUntil?: number;
  /** The deployment's status entries, which the issuer can flip: one per purpose it may exercise. */
  status?: StatusEntry[];
  /**
   * The status entries of the agent's registration: where its own lifecycle is recorded. Every
   * deployment of one agent is given the same ones.
   */
  registration?: StatusEntry[];
}

/** `value`, the member `name` of what is issued, held to being an instant a date can hold. */
function instantInput(name: string, value: unknown): number {
  if (!isInstant(value)) throw new RangeError(`${name} must be an instant: epoch milliseconds a date can hold`);
  return value;
}

/**
 * What is about to be signed, or handed back signed, as every verifier reads a signed document of
 * this module ({@link readSignedDocument}): the copy that read makes. `what` names the document
 * in what is thrown, as `A deployment credential`.
 *
 * @throws {RangeError} when it weighs more or nests deeper than a verifier reads.
 * @throws {TypeError} when it has no canonical JSON form, or names a member `__proto__`.
 */
export function asVerified(document: Record<string, unknown>, what = 'A deployment credential'): Record<string, unknown> {
  const read = readSignedDocument(document);
  if (read.ok) return read.document;
  if (read.fault === 'bounds') {
    throw new RangeError(`${what} weighs at most ${MAX_DOCUMENT_WEIGHT} and nests at most ${MAX_DOCUMENT_DEPTH} levels, or no verifier reads it`);
  }
  throw new TypeError(
    `${what} cannot carry what the input says: ${read.fault === 'proto' ? PROTO_MEMBER_REFUSAL : 'it would have no canonical JSON form, which no verifier reads'}`,
  );
}

/**
 * Issue a deployment credential as the agent's Responsible Party. `signer` is that party's Ed25519
 * key, with `signer.did` its DID and `signer.kid` one of its verification methods. Nothing is
 * signed until the input has been read as every verifier reads the credential, and nothing is
 * handed back until the credential signed has been read so again, with its proof, so what is
 * issued is a credential its own verifier takes. A credential that only its proof takes past what
 * a verifier reads, through a long `signer.kid`, is signed and then refused; a `signer.kid` with no
 * canonical JSON form, such as one that holds half a surrogate pair, is refused by the suite before
 * anything is signed.
 *
 * @throws {TypeError} when `options.now` is given and is not a function, or the input says
 *   something a credential does not carry: a member a status entry does not have, which the
 *   signature would cover and no verifier would read; a value with no canonical JSON form, such as
 *   text that is not well-formed Unicode, `undefined` or a date; or a member named `__proto__`.
 * @throws {RangeError} when `validFrom` or `validUntil` is given and is not an instant a date can
 *   hold, `validUntil` is before `validFrom`, the clock (`options.now`, default `Date.now`) throws
 *   or gives none, so there is nothing to date the credential by, or the credential would weigh
 *   more than `MAX_DOCUMENT_WEIGHT` or nest deeper than `MAX_DOCUMENT_DEPTH`.
 * @throws when the input does not otherwise make a deployment credential, or the signer cannot sign for it.
 */
export async function issueAgentDeployment(
  input: AgentDeploymentInput,
  signer: ProofSigner,
  options: { now?: () => number } = {},
): Promise<AgentDeploymentCredential> {
  functionOption('now', options.now, { optional: true });
  const now = datingInstant(options.now ?? Date.now, 'a deployment credential');
  const validFrom = input.validFrom === undefined ? now : instantInput('validFrom', input.validFrom);
  const validUntil = input.validUntil === undefined ? undefined : instantInput('validUntil', input.validUntil);
  if (validUntil !== undefined && validUntil < validFrom) throw new RangeError('validUntil must not be before validFrom');
  const drafted = {
    '@context': [CREDENTIALS_CONTEXT, WORKLOAD_CONTEXT],
    id: input.id ?? `urn:uuid:${globalThis.crypto.randomUUID()}`,
    type: ['VerifiableCredential', AGENT_DEPLOYMENT_TYPE],
    issuer: signer.did,
    validFrom: new Date(validFrom).toISOString(),
    ...(validUntil !== undefined ? { validUntil: new Date(validUntil).toISOString() } : {}),
    credentialSubject: {
      id: input.agent,
      workload: { spiffeId: input.workload },
      ...(input.registration !== undefined && input.registration.length > 0
        ? { registration: { status: input.registration } }
        : {}),
    },
    ...(input.status !== undefined && input.status.length > 0 ? { credentialStatus: input.status } : {}),
  };
  const unsigned = UnsignedDeploymentSchema.parse(drafted);
  if (!sameValue(unsigned, drafted)) {
    throw new TypeError(
      'A deployment credential cannot carry what the input says: a member no verifier reads, such as one a status entry does not have, would be signed',
    );
  }
  const signed = await signEddsaJcs2022(asVerified(unsigned), signer, { proofPurpose: 'assertionMethod', created: new Date(now).toISOString() });
  return AgentDeploymentCredentialSchema.parse(asVerified(signed));
}

/** A deployment credential that verified. */
export interface VerifiedAgentDeployment {
  /** The credential's `id`. */
  id: string;
  /**
   * The party that issued it: one the relying party believes for the workload's trust domain, as an
   * accepted Responsible Party or as a deployment issuer (`deploymentIssuers`). It is the agent's
   * Responsible Party only where {@link VerifiedAgentDeployment.responsibleParty} names it.
   */
  issuer: string;
  /** The agent it names. */
  agent: string;
  /** The workload the agent runs as. */
  workload: SpiffeId;
  /**
   * Epoch milliseconds the deployment ends, when it states an end: the earlier of its `validUntil`
   * and its proof's `expires`.
   */
  validUntil?: number;
  /**
   * The agent's Responsible Party, present only where the relying party named it
   * (`expect.responsibleParty`) and the credential was held to it: its issuer is that party, or a
   * deployment issuer believed for the workload's trust domain on behalf of that party, which is
   * accepted for the trust domain. Absent, nothing checked that the issuer may speak for this agent:
   * any issuer the relying party believes for the workload's trust domain is believed about any agent.
   */
  responsibleParty?: string;
  /** Its status entries: where the deployment's suspension and revocation are read. */
  status: StatusEntry[];
  /**
   * The status entries of the agent's registration: where the agent's own lifecycle is read. An
   * agent's lifecycle is read only from a credential its Responsible Party issued, so these are the
   * credential's own only where {@link VerifiedAgentDeployment.responsibleParty} is its issuer, and
   * none otherwise, whatever the credential names. A relying party names the Responsible Party in
   * `expect.responsibleParty`, or in the `responsibleParty` of a lookup, to have them.
   */
  registration: StatusEntry[];
  /** The digest that names this credential in evidence. */
  digest: Sha256Digest;
}

/**
 * The accountable entities a relying party accepts for a trust domain: the DIDs believed when
 * they say an agent runs as one of its workloads. `undefined` (or `null`), or an empty list, is a
 * trust domain whose deployments this relying party does not accept. A lookup that throws, or
 * answers anything else, has not said whom it accepts: it has failed, and a credential is refused
 * as `unavailable`. It answers at once: an async or generator function is refused when the options
 * are read, and any other lookup that answers a promise has every credential refused as
 * `unavailable`, at every call.
 */
export type DeploymentTrust = (trustDomain: string) => readonly string[] | undefined | null;

/** What a relying party already knows and the credential must agree with. */
export interface DeploymentExpectation {
  /** The agent DID, e.g. the signer of the request proof. */
  agent?: string;
  /** The SPIFFE ID, e.g. the workload the platform attested. */
  workload?: string;
  /**
   * The Responsible Party: the root issuer of the agent's delegation chain. The credential is its
   * own, or that of a deployment issuer the relying party believes for the workload's trust domain.
   * Named, the result carries it as `responsibleParty`, and the agent's registration entries where
   * the credential is its own. Left out, the issuer may be anyone the relying party believes for
   * the workload's trust domain, whoever's agent it names, and the result has neither.
   */
  responsibleParty?: string;
}

/** What a relying party may expect of a deployment credential: the members of {@link DeploymentExpectation}. */
const EXPECTED = ['agent', 'workload', 'responsibleParty'] as const;

/**
 * Why a deployment credential was refused.
 *
 * - `malformed`: not an agent deployment credential, larger or more deeply nested than one ever
 *   is, a document with no canonical JSON form, which no digest names, or one that names a member
 *   `__proto__` at any depth, which its proof covers and a copy of it drops.
 * - `responsible-party`: its issuer is not an accountable entity accepted for the workload's
 *   trust domain, or is not the one expected, where the relying party names no deployment issuers;
 *   or the Responsible Party expected is not accepted for the trust domain of another's workload.
 * - `deployment-issuer`: where the relying party names deployment issuers, its issuer is neither
 *   the Responsible Party expected nor a deployment issuer believed for the workload's trust domain.
 * - `unavailable`: it could not be checked. The lookup of the accountable entities accepted threw
 *   or answered with something that is not a list, or the DID resolver threw, did not answer in
 *   time, or found no document, whether it gives no cause or reports through `lastFailure`, as the
 *   library's own resolvers do, that the issuer's host could not be reached or answered none, that
 *   its own rules refused the host, or that its read ran out of time. Nothing is known against the
 *   credential, and it may be presented again.
 * - `signature`: its proof does not verify against a key of its issuer: the proof is not one, or
 *   its signature does not verify (`invalid_proof`); it was made for another purpose, or names a
 *   key the issuer's DID document does not list under `assertionMethod`, or a key of another DID
 *   (`key_not_authorized`); or what the resolver answered is not a DID document of the issuer, or
 *   the key it lists is not a usable Ed25519 key (`did_invalid`), as SPEC-ENTITY-CARD.md
 *   Appendix D.6 codes the proof of a credential a Card carries.
 * - `expired` / `not-yet-valid`: outside its validity window.
 * - `agent` / `workload`: it deploys another agent, or names another workload, than the one expected.
 * - `clock`: the verifier's clock threw or gave no instant, so no window could be confirmed. That is
 *   the clock's fault, and says nothing of the credential.
 */
export type AgentDeploymentRejection =
  | 'malformed'
  | 'responsible-party'
  | 'deployment-issuer'
  | 'unavailable'
  | 'signature'
  | 'expired'
  | 'not-yet-valid'
  | 'agent'
  | 'workload'
  | 'clock';

/**
 * The outcome of {@link verifyAgentDeployment}. A refusal carries the refusal code SPEC-WORKLOAD.md
 * §6.1 gives what refused it, with `transient`: `unavailable` is `runtime_error` when the lookup of
 * the accountable entities failed, and `deadline_exceeded` or `did_unavailable` when the DID
 * resolver did not answer in time or at all, found no document and gave no cause, or reports that
 * the issuer's DID document did not arrive in time or could not be read, as SPEC-ENTITY-CARD.md
 * Appendix D.6 codes those causes. It is `host_refused`, which is not transient, when the resolver
 * reports that its own rules refused the issuer's host: the operator admits the host, and the
 * credential is then checked. A `malformed` credential that names a member `__proto__` has a
 * `detail` that says so, in the verifier's words and none of the credential's.
 */
export type AgentDeploymentResult =
  | { ok: true; deployment: VerifiedAgentDeployment }
  | ({ ok: false; reason: AgentDeploymentRejection; detail?: string } & Coded);

/** The reason and code a deployment credential is refused with for how now falls outside its window. */
const WINDOW_REFUSALS: Readonly<Record<WindowBreach, readonly [AgentDeploymentRejection, RefusalCode]>> = {
  expired: ['expired', 'deployment_expired'],
  not_yet_valid: ['not-yet-valid', 'deployment_not_yet_valid'],
};

/**
 * The reason a deployment credential whose proof does not hold is refused for: `unavailable` where
 * its code says the proof could not be checked, a transient code or `host_refused`, and `signature`
 * where it says the proof does not verify against a key of its issuer.
 */
const proofRejection = (code: RefusalCode): AgentDeploymentRejection =>
  isTransientRefusal(code) || code === 'host_refused' ? 'unavailable' : 'signature';

/** The refusal of a deployment credential for `reason`, with `code`. */
const refused = (reason: AgentDeploymentRejection, code: RefusalCode, detail?: string): AgentDeploymentResult => ({
  ok: false,
  reason,
  ...coded(code),
  ...(detail !== undefined ? { detail } : {}),
});

/** Options for {@link verifyAgentDeployment}. */
export interface AgentDeploymentVerifyOptions {
  /** Resolves the Responsible Party's DID document. */
  didResolver: DIDResolver;
  /**
   * How long `didResolver` is waited for, in milliseconds, one or more (default {@link DEFAULT_DEPLOYMENT_KEY_WAIT_MS}).
   * A resolver that has not answered by then has failed, and the credential is refused as `unavailable`.
   */
  keyWaitMs?: number;
  /**
   * The accountable entities accepted for each trust domain. A lookup that throws, answers with
   * anything but a list or nothing, or answers a list that throws when it is read, accepts none,
   * and the credential is refused as `unavailable`.
   */
  accepted: DeploymentTrust;
  /**
   * The deployment issuers believed for each trust domain: the parties believed when they say an
   * agent runs as one of its workloads though they are not the agent's Responsible Party. Left
   * out, a credential is believed only from an issuer accepted for the workload's trust domain,
   * which is held to being the agent's own Responsible Party only where `expect.responsibleParty`
   * names it. It is read as `accepted` is, and fails as it does.
   */
  deploymentIssuers?: DeploymentTrust;
  /**
   * What the credential must agree with. Each member given is compared; none given compares
   * nothing. A member it does not have, or one that is not a name, is refused.
   */
  expect?: DeploymentExpectation;
  /**
   * Clock in epoch milliseconds (default `Date.now`). One that throws, or gives no instant,
   * refuses the credential as `clock`.
   */
  now?: () => number;
  /** Clock skew allowed, in seconds (default `DEFAULT_CLOCK_TOLERANCE_SEC`, at most `MAX_CLOCK_TOLERANCE_SEC`). */
  clockToleranceSec?: number;
}

/**
 * What a deployment credential is held to, found before any credential is read: the clock skew
 * allowed, the wait for the DID resolver, the clock, and the lookups nothing is verified without.
 *
 * @throws {TypeError} when `didResolver` has no `resolve` function, `now` is given and is not one,
 *   or `accepted` or a given `deploymentIssuers` is not a function or is an async or generator one.
 * @throws {RangeError} when `clockToleranceSec` is not a length of time within its bound, or
 *   `keyWaitMs` is not a wait of one millisecond or more a timer can keep.
 */
export function verifierSettings(options: Omit<AgentDeploymentVerifyOptions, 'expect'>): { tolerance: number; keyWaitMs: number } {
  functionOption('didResolver.resolve', options.didResolver?.resolve);
  functionOption('accepted', options.accepted);
  functionOption('deploymentIssuers', options.deploymentIssuers, { optional: true });
  for (const name of ['accepted', 'deploymentIssuers'] as const) atOnceOption(name, options[name], 'every credential would be refused as unavailable');
  functionOption('now', options.now, { optional: true });
  return {
    tolerance: clockToleranceOption(options.clockToleranceSec, DEFAULT_CLOCK_TOLERANCE_SEC),
    keyWaitMs: deadlineOption('keyWaitMs', options.keyWaitMs, DEFAULT_DEPLOYMENT_KEY_WAIT_MS, { least: 1 }),
  };
}

/**
 * Whether the relying party accepts `issuer` for `trustDomain`, or `undefined` when its lookup has
 * not said whom it accepts: it threw, answered something other than a list or nothing, or answered
 * a list that threw when it was read. The list is read whole, entry by entry, whatever it says it
 * includes. A promise is something other than a list, and one that fails later fails with nothing
 * waiting on it.
 */
export function accepts(accepted: DeploymentTrust, trustDomain: string, issuer: string): boolean | undefined {
  try {
    const answer: unknown = accepted(trustDomain);
    if (answer === undefined || answer === null) return false;
    if (!Array.isArray(answer)) {
      letGoOf(answer);
      return undefined;
    }
    const list: unknown[] = answer;
    let found = false;
    for (let index = 0, length = list.length; index < length; index += 1) found = list[index] === issuer || found;
    return found;
  } catch {
    return undefined;
  }
}

/** Whether either lookup believed the issuer: one that failed has not said, unless the other believed it. */
const eitherAccepts = (one: boolean | undefined, other: boolean | undefined): boolean | undefined =>
  one === true || other === true ? true : one === undefined || other === undefined ? undefined : false;

/**
 * Verify a deployment credential as a relying party: its shape, that its issuer is believed for the
 * workload's trust domain, as the Responsible Party or as a deployment issuer, and signed it, its
 * validity window, and that it deploys what the caller expected. Whether its issuer may speak for
 * this agent is checked only where `expect.responsibleParty` names the agent's Responsible Party,
 * and the agent's registration entries are reported only from a credential that party issued
 * ({@link VerifiedAgentDeployment.responsibleParty}). Neither status is read here; those
 * are questions about now, which a reader of its status lists answers, where this is a question about the
 * document. Nothing about the credential makes it throw, and nothing its lookups or its clock do:
 * the DID resolver is waited for no longer than `keyWaitMs`, and a clock that throws, or gives no
 * instant, refuses the credential as `clock`.
 *
 * Every check that needs no DID document runs before the issuer's is resolved: whose word it is,
 * what its proof is, its window, the agent and workload expected, and the Responsible Party it
 * names. So nothing is fetched for a credential refused on its face, and a refusal whose code is
 * transient, of a lookup, the clock or the DID resolver that failed, is given only where no check
 * found a rule broken whose code is not (SPEC-WORKLOAD.md §6.2).
 *
 * @throws {TypeError} when `didResolver` has no `resolve` function, `accepted` or a given
 *   `deploymentIssuers` is not a function or is an async or generator one, `now` is given and is
 *   not a function, or `expect` is given and is not an expectation.
 * @throws {RangeError} when `clockToleranceSec` is not a length of time within its bound, or
 *   `keyWaitMs` is not a wait of one millisecond or more a timer can keep.
 */
export async function verifyAgentDeployment(
  credential: unknown,
  options: AgentDeploymentVerifyOptions,
): Promise<AgentDeploymentResult> {
  const { tolerance, keyWaitMs } = verifierSettings(options);
  const expect: DeploymentExpectation = expectationOption(options.expect, EXPECTED);
  // The proof is over every member the credential has, named by a schema or not, so the whole of it
  // is bounded, and read once, before anything else reads it: everything after reads the copy.
  const read = readSignedDocument(credential);
  if (!read.ok) return refused('malformed', 'deployment_malformed', read.fault === 'proto' ? PROTO_MEMBER_REFUSAL : undefined);
  const { document } = read;
  const parsed = AgentDeploymentCredentialSchema.safeParse(document);
  if (!parsed.success) return refused('malformed', 'deployment_malformed');
  const { data } = parsed;
  // The parse above already held these three to their forms. A bound finer than a millisecond is
  // read at the millisecond inside the window, a start rounded up and an end down, so the window
  // read is never wider than the one stated (SPEC-WORKLOAD.md §6.1 rule 4).
  const workload = parseWorkloadId(data.credentialSubject.workload.spiffeId) as SpiffeId;
  const validFrom = parseDateTime(data.validFrom, 'up') as number;
  // The window ends at the earliest end the credential states: its own, or its proof's.
  const ends = [parseDateTime(data.validUntil, 'down'), parseDateTime(data.proof.expires, 'down')].filter((end) => end !== undefined);
  const validUntil = ends.length === 0 ? undefined : Math.min(...ends);
  // The digest is over the document as received, members no schema names included.
  const digest = await documentDigest(document);

  // Every check that needs no DID document comes before the issuer's is fetched, so that nothing is
  // fetched for a credential refused on its face, nor for one whose issuer the relying party might
  // not believe (SPEC-WORKLOAD.md §6.1 rule 2, §6.2). A lookup or a clock that failed has not
  // decided anything, so its refusal, which is transient, waits until every check that can refuse
  // the credential for what it is has held.

  // Whose statement it is. Another party than the Responsible Party expected is believed as a
  // deployment issuer, where the relying party names any; every other issuer as an accepted
  // Responsible Party.
  const { deploymentIssuers } = options;
  const deployedByAnother = deploymentIssuers !== undefined && expect.responsibleParty !== undefined && expect.responsibleParty !== data.issuer;
  const accepted = deployedByAnother
    ? accepts(deploymentIssuers, workload.trustDomain, data.issuer)
    : eitherAccepts(
        accepts(options.accepted, workload.trustDomain, data.issuer),
        deploymentIssuers !== undefined && expect.responsibleParty === undefined ? accepts(deploymentIssuers, workload.trustDomain, data.issuer) : false,
      );
  if (accepted === false) return refused(deploymentIssuers !== undefined && expect.responsibleParty !== data.issuer ? 'deployment-issuer' : 'responsible-party', 'untrusted_issuer');

  // What its proof is, before whether it holds.
  const form = proofFormVerdict(document, 'assertionMethod');
  if (!form.holds) return refused(proofRejection(form.code), form.code);
  const now = readClock(options.now ?? Date.now);
  if (now !== undefined) {
    const breach = windowBreach(validFrom, validUntil, now, tolerance * 1000);
    if (breach !== undefined) return refused(...WINDOW_REFUSALS[breach]);
  }
  // A credential that deploys another agent or workload than the caller's is bound to someone else.
  if (expect.agent !== undefined && expect.agent !== data.credentialSubject.id) return refused('agent', 'deployment_mismatch');
  if (expect.workload !== undefined && expect.workload !== workload.id) return refused('workload', 'deployment_mismatch');
  // Another party issued it: the Responsible Party it deployed for is held to the list an issuer was.
  // That list is read only for a credential nothing above refused.
  const party =
    expect.responsibleParty === undefined || expect.responsibleParty === data.issuer
      ? true
      : deploymentIssuers !== undefined && accepts(options.accepted, workload.trustDomain, expect.responsibleParty);
  if (party === false) return refused('responsible-party', 'untrusted_issuer');
  // A lookup the host supplies that failed has not said whom it accepts.
  if (accepted === undefined || party === undefined) return refused('unavailable', 'runtime_error');

  // The signature check is over the document as received too: it covers the members no schema
  // names. A proof that does not hold is the refusal, unless it could not be checked and the clock
  // failed too, which was found first.
  const proof = await proofVerdict(document, options.didResolver, 'assertionMethod', keyWaitMs);
  if (!proof.holds && !isTransientRefusal(proof.code)) return refused(proofRejection(proof.code), proof.code);
  if (now === undefined) return refused('clock', 'runtime_error');
  if (!proof.holds) return refused('unavailable', proof.code);

  // Every check above that names the Responsible Party passed, so the credential is held to it. The
  // agent's lifecycle is that party's to say, so it is read only from a credential that party issued.
  const { responsibleParty } = expect;
  return {
    ok: true,
    deployment: {
      id: data.id,
      issuer: data.issuer,
      agent: data.credentialSubject.id,
      workload,
      ...(validUntil !== undefined ? { validUntil } : {}),
      ...(responsibleParty !== undefined ? { responsibleParty } : {}),
      status: data.credentialStatus ?? [],
      registration: responsibleParty !== undefined && responsibleParty === data.issuer ? (data.credentialSubject.registration?.status ?? []) : [],
      digest,
    },
  };
}
