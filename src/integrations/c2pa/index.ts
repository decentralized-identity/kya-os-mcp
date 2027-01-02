/** Experimental SPEC-C2PA §§3–5. No JPEG parser, trust store or live authorization here. */
import * as z from 'zod';
import { DelegationCredentialSchema, issuerDid, validateDelegationChain, type DelegationCredential } from '../../card/delegation.js';
import { computeRequestHash } from '../../card/proof/canonical.js';
import { CardProofMetaSchema, PROOF_PROFILE_V1, type CardProofMeta } from '../../card/proof/types.js';
import { digestDelegationChain } from '../../delegation/chain-digest.js';
import { delegationRefOf } from '../../delegation/delegation-ref.js';
import { isDigest } from '../../delegation/digest-form.js';
import { findBindingMismatch, type ProofBindingMismatch } from '../../proof/binding.js';
import { computeCanonicalHashes, type ProofOptions } from '../../proof/generator.js';
import { requestProofDigest } from '../../proof/request-proof-digest.js';
import { RESPONSE_PROOF_PROFILE_ENVELOPE, validateDetachedProof, type DetachedProof } from '../../types/protocol.js';
import { sha256Digest } from '../../utils/digest.js';

export const CROP_PROFILE = 'org.kya-os.c2pa.crop.v0';
export const DELEGATION_ASSERTION_LABEL = 'org.example.delegation';
export const CAWG_CROP_PROFILE = 'kya-os-card-crop-v1';
const TOOL = 'newsroom.crop';
const ACTION = 'c2pa.cropped';
/** The c2pa.cropped parameter that records the requested rectangle, in pixels of the oriented input. */
export const CROP_RECTANGLE_PARAMETER = 'org.kya-os.crop';
const digest = z.string().refine(isDigest);
const index = z.number().int().nonnegative();
const size = z.number().int().positive();
const rectangle = { x: index, y: index, width: size, height: size };
const rectangleSchema = z.object(rectangle).strict();

/**
 * Supply independently validated values from the active JPEG claim. dataHash
 * is the included-byte digest, actionsDigest the claim's hashed reference.
 * The adapter must enforce uniqueness, SHA-256 and the exclusion rules of §4.
 */
export interface CropManifest {
  dataHash: string;
  actionsDigest: string;
  actions: readonly { action: string; parameters?: Readonly<Record<string, unknown>> }[];
}

const resultSchema = z.object({
  content: z.array(z.unknown()),
  isError: z.literal(false),
  structuredContent: z.object({
    profile: z.literal(CROP_PROFILE),
    output: z.object({ mediaType: z.literal('image/jpeg'), dataHash: digest }).strict(),
    edit: z.object({ actionsDigest: digest, index, action: z.literal(ACTION) }).strict(),
  }).strict(),
}).strict();

const requestSchema = z.object({
  method: z.literal('tools/call'),
  params: z.object({
    name: z.literal(TOOL),
    arguments: z.object({
      source: z.string().min(1), story: z.string().min(1),
      ...rectangle,
    }).strict(),
  }).strict(),
}).strict();

const grantSchema = DelegationCredentialSchema.refine(vc => Boolean(vc.id && vc.proof));
const proofSchema = CardProofMetaSchema.refine(p => p.prf === PROOF_PROFILE_V1);
const evidenceSchema = z.object({
  profile: z.literal(CROP_PROFILE),
  chain: z.tuple([grantSchema]),
  request: requestSchema,
  requestProof: proofSchema,
  result: resultSchema,
  responseProof: z.custom<DetachedProof>(value => validateDetachedProof(value).success),
}).strict();

export type CropEvidence = z.infer<typeof evidenceSchema>;

/** Parse bounded JSON after the adapter has rejected duplicate keys. This checks shape only. */
export function parseCropEvidence(value: unknown): CropEvidence {
  return evidenceSchema.parse(value);
}

const assertionSchema = z.object({
  version: z.literal(1),
  profile: z.literal(CAWG_CROP_PROFILE),
  delegate: z.string().min(1),
  target: z.string().min(1),
  operation: z.literal(TOOL),
  action: z.object({ label: z.literal('c2pa.actions.v2'), index }).strict(),
  evidence: evidenceSchema,
}).strict().superRefine(({ delegate, target, action, evidence }, ctx) => {
  const { did, audience } = evidence.requestProof;
  const signed = evidence.result.structuredContent.edit.index;
  const disagree = (path: string[], message: string): void => ctx.addIssue({ code: 'custom', path, message });
  if (delegate !== did) disagree(['delegate'], `delegate ${delegate} disagrees with the request proof signer ${did}`);
  if (target !== audience) disagree(['target'], `target ${target} disagrees with the request proof audience ${audience}`);
  if (action.index !== signed) {
    disagree(['action', 'index'], `action.index ${action.index} (covered by the C2PA claim signature and any CAWG endorsement) `
      + `disagrees with edit.index ${signed} (covered by the service response proof)`);
  }
});

export type CropAssertion = z.infer<typeof assertionSchema>;

/**
 * Validate the shared carrier before checking native signatures and manifest bindings.
 * Only this function compares the outer selectors with the evidence, so call it before
 * findCropBindingMismatch. Its messages say what should cover each index. It checks no signature.
 */
export function parseCropAssertion(value: unknown): CropAssertion {
  return assertionSchema.parse(value);
}

/** Derive the selectors from the request and service result. */
export function createCropAssertion(evidence: CropEvidence): CropAssertion {
  return parseCropAssertion({
    version: 1, profile: CAWG_CROP_PROFILE,
    delegate: evidence.requestProof.did, target: evidence.requestProof.audience,
    operation: evidence.request.params.name,
    action: { label: 'c2pa.actions.v2', index: evidence.result.structuredContent.edit.index },
    evidence,
  });
}

/** Prepare the complete MCP result before the service signs the envelope. */
export function createCropResult(manifest: CropManifest, actionIndex: number): CropEvidence['result'] {
  index.parse(actionIndex);
  const selected = manifest.actions[actionIndex];
  if (selected?.action !== ACTION) throw new RangeError('Expected a crop action at this index');
  if (!rectangleSchema.safeParse(selected.parameters?.[CROP_RECTANGLE_PARAMETER]).success) {
    throw new TypeError(`Expected the crop rectangle in the ${CROP_RECTANGLE_PARAMETER} parameter`);
  }
  return resultSchema.parse({
    content: [],
    isError: false,
    structuredContent: {
      profile: CROP_PROFILE,
      output: { mediaType: 'image/jpeg', dataHash: manifest.dataHash },
      edit: { actionsDigest: manifest.actionsDigest, index: actionIndex, action: ACTION },
    },
  });
}

/** Use only after the live guard accepted this proof and grant. Pass the entire result as response.data. */
export async function cropProofOptions(proof: CardProofMeta, grant: DelegationCredential): Promise<ProofOptions> {
  proofSchema.parse(proof);
  grantSchema.parse(grant);
  const cap = grant.credentialSubject;
  if (cap.invoker !== proof.did || cap.invocationTarget !== proof.audience || !cap.allowedAction.includes(TOOL)) {
    throw new TypeError('Expected a crop grant for this caller and service');
  }
  const delegationRef = await delegationRefOf(grant, sha256Digest);
  if (!delegationRef) throw new TypeError('The crop grant needs a credential id');
  return {
    profile: RESPONSE_PROOF_PROFILE_ENVELOPE,
    requestProofDigest: await requestProofDigest(proof, sha256Digest),
    delegationChainDigest: (await digestDelegationChain([grant], sha256Digest)).chain,
    delegationRef,
    clientDid: proof.did,
  };
}

/** Local policy for a single grant. Never copy these expectations from the assertion being checked. */
export interface CropPolicy {
  issuer: string;
  service: string;
  delegationChainDigest: string;
  source: string;
  story: string;
}

export type CropMismatch = ProofBindingMismatch['binding'] | 'profile' | 'parties' | 'scope'
  | 'grant-window' | 'grant-caveats' | 'card-request' | 'output' | 'actions' | 'action-index' | 'rectangle';

/**
 * Compare parsed evidence with independent expectations. As with findBindingMismatch,
 * undefined means only that the values match. It establishes NO signature validity,
 * issuer trust, live authorization, historical authority or CAWG endorsement.
 * The grant window is held to the time the service states in its proof, with the
 * default clock tolerance. That time is self-reported, so a match is consistency only.
 * A caveat other than ValidUntil is refused: this profile has no way to evaluate it.
 * The evidence must come from parseCropAssertion: the outer selectors are not visible here.
 * Malformed signed forms may throw. Never treat an exception as a match.
 */
export async function findCropBindingMismatch(
  evidence: CropEvidence, manifest: CropManifest, policy: CropPolicy,
): Promise<CropMismatch | undefined> {
  const { request, requestProof: caller, result, responseProof: { meta }, chain } = evidenceSchema.parse(evidence);
  const [grant] = chain;
  const cap = grant.credentialSubject;
  if (meta.prf !== RESPONSE_PROOF_PROFILE_ENVELOPE || meta.sessionId !== undefined) return 'profile';
  if (issuerDid(grant) !== policy.issuer || meta.did !== policy.service || meta.audience !== policy.service
    || caller.audience !== policy.service || cap.invoker !== caller.did
    || (cap.controller !== undefined && cap.controller !== caller.did)
    || (meta.clientDid !== undefined && meta.clientDid !== caller.did)) return 'parties';

  if (caller.requestHash !== await computeRequestHash(request)) return 'card-request';
  // Core also accepts legacy request shapes. This profile requires the current one.
  if (meta.requestHash !== (await computeCanonicalHashes(request, undefined, sha256Digest)).requestHash) return 'request';
  const mismatch = await findBindingMismatch(meta, {
    request, requestProof: caller, response: { data: result }, delegationChain: chain,
  }, sha256Digest);
  if (mismatch) return mismatch.binding;

  const args = request.params.arguments;
  if (cap.invocationTarget !== policy.service || cap.parentCapability !== policy.service
    || cap.parentCredentialDigest !== undefined || !cap.allowedAction.includes(TOOL)
    || meta.delegationChainDigest !== policy.delegationChainDigest
    || args.source !== policy.source || args.story !== policy.story) return 'scope';

  // Everything else this validates is compared above, so a refusal here is the grant's time limits.
  const limits = validateDelegationChain(chain, { now: () => meta.ts * 1000 });
  if (cap.caveats?.some(caveat => caveat.type !== 'ValidUntil') || limits.unknownCaveats?.length) return 'grant-caveats';
  if (!limits.ok) return 'grant-window';

  const { output, edit } = result.structuredContent;
  if (output.dataHash !== manifest.dataHash) return 'output';
  if (edit.actionsDigest !== manifest.actionsDigest) return 'actions';
  const selected = manifest.actions[edit.index];
  if (selected?.action !== edit.action) return 'action-index';
  const recorded = rectangleSchema.safeParse(selected.parameters?.[CROP_RECTANGLE_PARAMETER]);
  if (!recorded.success || recorded.data.x !== args.x || recorded.data.y !== args.y
    || recorded.data.width !== args.width || recorded.data.height !== args.height) return 'rectangle';
  return undefined;
}
