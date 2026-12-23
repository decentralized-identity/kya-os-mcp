# One delegated crop

## Signed JPEG round trip

Run the [TypeScript example](./round-trip.ts) and [Rust adapter](./rust/src/main.rs)
from the KYA-OS repository root. Install the repository dependencies with
`pnpm install --frozen-lockfile` and have Rust and Cargo available.

This example currently uses the sibling worktree
`../c2pa-rs-dynamic-assertions` for the SDK and its test fixtures.
It requires the local dynamic assertion ordering fix on top of
[c2pa-rs 4851e617](https://github.com/contentauth/c2pa-rs/commit/4851e617).
That upstream revision alone still passes placeholder hashes to later
callbacks. The first build may need network access for dependencies.

```sh
pnpm run example:c2pa
```

The command prints a temporary directory containing a signed `crop.jpg`, the extracted assertion in
`delegation.json`, public verification settings in `pins.json` and negative test files. Verify
the original again in a separate process by substituting that directory below.

```sh
dir=/path/printed/by/the/example
pnpm run example:c2pa verify "$dir/crop.jpg" "$dir/pins.json"
```

Keep the public settings under verifier control. They pin the agent and service
keys, agent certificate, expected newsroom and scope, and the local time at which the fixture
observed the request. Accepting a replacement settings file from the presenter
would let that presenter choose the trust policy.

1. TypeScript creates ephemeral Ed25519 identities, issues a one-hour grant
   and signs the crop request. The agent keeps its private key in TypeScript.
2. Rust crops the SDK's Apollo 17 fixture to 320 × 240, records the source as
   a parent and adds the crop to the opening action's assertion. The crop
   action records the requested rectangle in its `org.kya-os.crop` parameter. The SDK's
   dynamic assertion callback supplies the salted actions digest. Rust sends
   that and the included JPEG digest back before signing the claim.
3. The service signs the result. TypeScript wraps the evidence in the shared
   CAWG envelope with profile `kya-os-card-crop-v1`. Rust embeds it as
   `org.example.delegation`. The requesting agent then signs a separate
   `cawg.identity` assertion with the same Ed25519 key it used for its
   request. Finally the manifest creator signs the claim with the SDK's
   ES256 test key.
4. A fresh reader checks the claim signature, manifest signer certificate,
   assertion references, included JPEG bytes and CAWG endorsement. TypeScript
   verifies the grant, request and service signatures and checks the
   rectangle, the grant's time limits and local policy.
5. The run must reject changed JPEG bytes, changed evidence, the wrong story,
   an unrelated endorser and a substituted certificate pin.

### Agent endorsement

The [Rust CAWG adapter](./rust/src/cawg.rs) uses the SDK's
`X509CredentialHolder` and `cawg.x509.cose`. The signer payload covers exactly
three hashed references in the active claim.

| Reference | Agent endorsement |
|---|---|
| `c2pa.hash.data` | The bound output JPEG |
| `c2pa.actions.v2` | The ordered opening and crop actions |
| `org.example.delegation` | The grant, interaction proofs and signed selector for the crop |

The asset digest inside `c2pa.hash.data` covers the included JPEG bytes.
The identity assertion references the hash of that hard binding assertion,
including its exclusion information. The action and delegation assertions
have separate hashes because changing the manifest can leave the asset
digest unchanged.

Register the evidence callback before the SDK's `IdentityAssertionBuilder`.
The SDK finalizes the evidence and passes its updated hashed reference to
the identity builder. The builder includes the hard binding automatically.
The adapter requests the actions and delegation references explicitly and
compares all three to the signed claim on read.

The agent and Rust adapter run as one trusted local application. Rust provides
the COSE signing input over a private process pipe. The agent checks that the
leaf certificate contains its public key before signing. Do not expose this
signing callback to untrusted callers.

The example issues a one-day test certificate and pins that exact leaf in
the SDK's CAWG trust settings. The verifier requires CAWG signature, credential
trust and well-formedness success for the active identity. It then checks the
leaf key against the independently pinned agent key and the verified request
DID. A valid signature from an unrelated actor fails this last check.

These local pins do not establish public trust or a real-world identity.
General viewers may report untrusted credentials. The request check uses the
recorded local observation time and an isolated nonce cache. There is no
trusted timestamp or live status service. Historical authority remains
undetermined. The example reports the endorsement as verified under a local
pin and requires one, although the profile makes it optional. The profile carries no publication decision, so the verifier
reports publication authorization as not evaluated. Regenerate the fixture
after its certificate expires.

The adapter handles the JPEG layout it produces, with one APP11 segment after
the JFIF header and a 16 KiB JSON assertion reservation. It reads the SDK's
detailed representation for data hash exclusions and actions. It is intended
for these generated files only. A general reader would need support for other
layouts and duplicate JSON key detection before SDK deserialization.

For [TypeScript-only tests](../../src/integrations/c2pa/__tests__/crop.test.ts)
with synthetic manifest values run `pnpm exec vitest run src/integrations/c2pa`.

## Service API without the optional endorsement

After the live guard verifies the agent, delegation, resource policy and status,
prepare the output and freeze the actions assertion. Supply the values described
in §4.2 as `manifest`. Use the same action order as the final JPEG.
The crop action must record the requested rectangle in `CROP_RECTANGLE_PARAMETER`.

```ts
import {
  CROP_PROFILE, DELEGATION_ASSERTION_LABEL, createCropResult,
  cropProofOptions, createCropAssertion, parseCropEvidence,
} from '@kya-os/mcp/c2pa';

const result = createCropResult(manifest, 1);
const options = await cropProofOptions(requestProof, grant);
const responseProof = await generator.generateProof(
  request, { data: result }, { audience: serviceDid }, options,
);
const assertion = createCropAssertion(parseCropEvidence({
  profile: CROP_PROFILE, chain: [grant], request, requestProof, result, responseProof,
}));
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
import { parseCropAssertion, findCropBindingMismatch } from '@kya-os/mcp/c2pa';

const { evidence } = parseCropAssertion(assertionJson);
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
They hold the grant's time limits to the service's stated time and refuse any
caveat other than `ValidUntil`.
They leave the agent signature, grant signature, historical status,
manifest signer trust and any CAWG endorsement to separate checks. Never use a
match to authorize a live call. Without trusted execution and status evidence,
historical authority remains undetermined.
