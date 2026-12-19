# One delegated crop

This experiment implements the evidence comparison in [SPEC-C2PA](../../SPEC-C2PA.md).
Run the [signed example and negative cases](../../src/integrations/c2pa/__tests__/crop.test.ts)
from the repository root with `pnpm exec vitest run src/integrations/c2pa`.
The test generates keys and signatures and supplies synthetic manifest digests.
It requires no network access or real photographs.

## Service

After the live guard verifies the agent, delegation, resource policy and status,
prepare the output and freeze the actions assertion. Supply the values described
in §4.2 as `manifest`. Use the same action order as the final JPEG.

```ts
import {
  CROP_PROFILE, DELEGATION_ASSERTION_LABEL, createCropResult,
  cropProofOptions, parseCropEvidence,
} from '@kya-os/mcp/c2pa';

const result = createCropResult(manifest, 1);
const options = await cropProofOptions(requestProof, grant);
const responseProof = await generator.generateProof(
  request, { data: result }, { audience: serviceDid }, options,
);
const assertion = parseCropEvidence({
  profile: CROP_PROFILE, chain: [grant], request, requestProof, result, responseProof,
});
```

Here `generator` is the service's `ProofGenerator`. Pass the covered request
without transport metadata. Give the C2PA writer `DELEGATION_ASSERTION_LABEL`
and the JSON assertion before signing the claim. All covered inputs become public.

## Publisher

First validate the JPEG and active manifest with a C2PA implementation. Require
one directly referenced evidence assertion and reject duplicate JSON keys
before parsing. Obtain the data hash, actions reference digest and actions array
from that validated manifest independently of the service result.

```ts
import { parseCropEvidence, findCropBindingMismatch } from '@kya-os/mcp/c2pa';

const evidence = parseCropEvidence(assertionJson);
const mismatch = await findCropBindingMismatch(evidence, validatedManifest, policy);
if (mismatch !== undefined) throw new Error(mismatch);

const { request, requestProof, responseProof, result, chain } = evidence;
const service = await verifier.verifyProofArtifact(responseProof, trustedServiceKey, {
  request, requestProof, response: { data: result }, delegationChain: chain,
});
if (!service.valid) throw new Error('Invalid service proof');
```

Use a `ProofVerifier` and an independently resolved service assertion key.
Pin the issuer, service, approved chain digest, source and story in local policy.
Treat parsing exceptions as failures. Never derive these expectations from the
JPEG being inspected.

These steps compare bindings and check the retained **service** signature.
They leave the agent signature, grant signature and caveats, historical status,
manifest signer trust and any CAWG endorsement to separate checks. Never use a
match to authorize a live call. Without trusted execution and status evidence,
historical authority remains undetermined.
