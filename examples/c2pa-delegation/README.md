# One delegated crop

## Signed JPEG round trip

Run the [TypeScript example](./round-trip.ts) and [Rust adapter](./rust/src/main.rs)
from the KYA-OS repository root. Install the repository dependencies with
`pnpm install --frozen-lockfile` and have Rust, Cargo and a sibling
[`../c2pa-rs` checkout](https://github.com/contentauth/c2pa-rs/tree/03ca45b80e53d6158162ad31908cf39c0ad438c2)
available. The linked revision is the version tested. Cargo uses that local SDK
and its test fixtures. The first build may need network access for dependencies.

```sh
pnpm run example:c2pa
```

The command prints a temporary directory containing a signed `crop.jpg`, public
verification settings in `pins.json` and two deliberately changed JPEGs. Verify
the original again in a separate process by substituting that directory below.

```sh
dir=/path/printed/by/the/example
pnpm run example:c2pa verify "$dir/crop.jpg" "$dir/pins.json"
```

Keep the public settings under verifier control. They pin the agent and service
keys, expected newsroom and scope, and the local time at which the fixture
observed the request. Accepting a replacement settings file from the presenter
would let that presenter choose the trust policy.

1. TypeScript creates ephemeral Ed25519 identities, issues a one-hour grant
   and signs the crop request. Only the rectangle and public evidence go to Rust.
2. Rust crops the SDK's Apollo 17 fixture to 320 × 240, records the source as
   a parent and adds the crop to the opening action's assertion. The SDK's
   dynamic assertion callback supplies the salted actions digest. Rust sends
   that and the included JPEG digest back before signing the claim.
3. TypeScript signs the envelope and returns the evidence. Rust embeds it
   as `org.kya-os.delegation` and signs the JPEG using the SDK's ES256 test key.
4. A fresh Rust reader checks the claim signature, pinned leaf certificate,
   assertion references and hard binding. It recomputes the included-byte
   digest and returns the stored evidence and action list to TypeScript.
5. TypeScript checks the grant, request and service signatures and compares
   the bindings with local policy. It rejects a changed JPEG byte, a modified
   story inside the assertion and an independently changed story policy.

This is a fixture for [SPEC-C2PA](../../SPEC-C2PA.md). The SDK's publicly distributed
test signing key is unsuitable for establishing real signer trust. Expect an
untrusted certificate in general C2PA viewers. The request check uses the
recorded local observation time and an isolated nonce cache. The demo has
no trusted execution timestamp, live status service or CAWG endorsement.

The adapter handles the JPEG layout it produces, with one APP11 segment after
the JFIF header and a 16 KiB JSON assertion reservation. It reads the SDK's
detailed representation for data hash exclusions and actions. It is intended
for these generated files only. A general reader would need support for other
layouts and duplicate JSON key detection before SDK deserialization.

For [TypeScript-only tests](../../src/integrations/c2pa/__tests__/crop.test.ts)
with synthetic manifest values run `pnpm exec vitest run src/integrations/c2pa`.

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
