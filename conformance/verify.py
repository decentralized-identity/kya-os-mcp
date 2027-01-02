#!/usr/bin/env python3
"""KYA-OS Entity Card proof — INDEPENDENT cross-language conformance verifier.

The second-language complement to the TypeScript `ConformanceAdapter` contract: a pure-Python-stdlib
re-implementation of the `org.kya-os/proof.v1` verification path that shares NO code with the reference
adapter. It reads the SAME framework vector file the runner does (`conformance/vectors/card-proof.json`),
selects the positive (`expected == "pass"`) vector, and against that self-contained artifact it re-derives
the RFC 8785 (JCS) canonicalization, recomputes the SHA-256 `requestHash`, and verifies BOTH the detached
EdDSA JWS and the RFC 9421 HTTP Message Signature sibling against the vector's embedded DID-keyed JWKS. A
green run proves cross-language canonicalization + Ed25519 signature parity — the JCS cross-language
guarantee the polyglot toolchain rests on. Every vector of that file must then have the verdict it
expects by the steps of SPEC-ENTITY-CARD.md 11.2, as attestation_codes.py reads them.

The same run also verifies the positive audit-integrity vector using an
independent RFC 9162 Merkle implementation (leaf/node domain separation,
inclusion proof, and consistency proof), and the delegation chain binding of
SPEC.md 7.8 over the `signed-proof/delegation-*` vectors: it holds each
response proof as the TypeScript reference holds it (its form, its signer,
its time, its JWS read segment by segment and verified over the payload
rebuilt from its claims, then the request and the response it binds),
recomputes every credential digest and the chain digest from the signed
forms, derives the reference of the chain's last credential, and holds all of
it against the claims the proof signs. Every signed-proof vector must have the
verdict it expects, and the proof path is held to the cases of proof_cases.py,
which the TypeScript reference is held to as well, and their signer to the key
and signature RFC 8032 gives for its key. A copy of the chain that differs
in nothing signed must match, and so must a refusal held against the chain it
refused by a verifier that asks for a refusal. A chain with a re-issued hop, a
proof whose claim was stripped, a proof that binds no chain, a refusal held as
though the call was allowed, a chain whose VC-JWT has no signed form, and a
proof that names another credential than the one presented must each fail for
that reason and no other. A credential nested as deep as 7.8 allows must be
bound and one nested a level deeper must have no signed form, and a VC-JWT
whose payload is nested a level deeper than that must show no id. The values
7.8 gives no signed form must be refused a digest, and the ids 7.8 refers to
by digest must be, in tables the TypeScript tests
(`src/delegation/__tests__/chain-digest.test.ts` and `delegation-ref.test.ts`)
hold their reading to as well.
Every status-list vector is independently checked by status_list.py: authority,
both Ed25519 proofs, the list's validity window, bounded gzip decoding and the
strict indexed bit read.
Of the entity-card vectors that turn on a hop's commitment to its parent
(SPEC.md 6.10), each chain is read here too: the parent digest a hop states
must be the 7.8 digest of the hop before it, and the root states none. The
`delegation-chain/parent-digest-*` vectors are read the same way, for the same
commitment in the base profile (SPEC.md 6.2).
Every `signed-proof/request-binding-*` vector is checked by request_binding.py:
a holder's request proof is held as a response proof is, and then to the
delegation its call presented, by the statement of the protected header its
signature covers (SPEC.md 7.8). A proof that names the credential presented
must be bound, and one that names another, states a malformed value, or had its
statement changed after signing must each fail for that reason and no other.
Every `signed-proof/response-proof-*` vector is checked by request_proof.py and chain_binding.py: a
response proof that names the request proof its call carried, by the digest of that request
proof's signed form (SPEC.md 7.8), is held to the request proof the caller sent, of the session
form or the Entity Card form. A response proof held to its own request proof must be accepted, sent
detached or with the spare bits of its signature set as well, and one held to the request proof
of another call with the same tool and arguments, one that names none, and one held to a request
proof with no signed form must each fail for that reason and no other. The digest of the first
request proof of Appendix C.5 must be the one Appendix C.6 gives.
Every `did-webvh-resolution` vector is read by webvh_log.py: the DID's log is
held to its SCID, its hash chain, each entry's proof under the update keys in
force and their pre-rotation commitments, its version times, its witness
threshold and its deactivation, then read at the entry in force when the
evidence was signed, or at its last (SPEC-ENTITY-CARD.md 5.5). Each negative
must fail for the reason it was made for and no other. A vector that serves the
did:web document of the DID's location, which lists the key, must fail without
that document ever being read. The did:webvh issuers of
`delegation-chain/did-webvh-*` resolve from their logs the same way, and each
delegation's signature is checked under the key its issuer lists; the card
proof of `card-proof/did-webvh-kid` is checked as the golden one is, and the
kid of `did-webvh-kid-of-parallel-did-web` names another DID than its proof's.

Every credential an `entity-card-attestation` vector carries, its status lists included, is checked
by attestation_proofs.py: each eddsa-jcs-2022 proof over its RFC 8785 form, an integer beyond
2^53 - 1 written as RFC 8785 writes it, and each JWT, under its issuer's key, a did:key from the DID
and any other from the vector's DID documents. Every one must verify but those the vectors are made
so that they do not, and each of those must not.

Every `agent-deployment` vector, and every `workload-identity` vector but those of an X.509-SVID,
which the standard library cannot parse, is read by workload_codes.py from SPEC-WORKLOAD.md alone:
each deployment credential's eddsa-jcs-2022 proof against its issuer's DID document, each JWT-SVID,
WIT and WPT signature with RSASSA-PKCS1-v1_5 or Ed25519, and the codes of every rule each vector
breaks, which must be the codes the normative suite allows; then the one code the reference gives,
by the order REFERENCE-IMPLEMENTATION.md states, and no DID document read for a credential the
reference refuses on its face.

Zero external dependencies: SHA-256 via `hashlib`, JCS via an exact RFC 8785 serializer
(ECMAScript number formatting and UTF-16 code-unit object-key ordering, covering the full admitted
value space including fractional numbers and non-BMP keys), and Ed25519 verification via the
RFC 8032 reference implementation. No pip install required.

This script is the driver: it reads the vector files, makes each check, and reports it under its
name. What it checks with is in the modules beside it, one job to each:

    ed25519.py           Ed25519 signatures, the RFC 8032 reference implementation
    strict_json.py       JSON written as RFC 8785 has it, and read as JSON.parse reads it
    base64url.py         base64url and base64, as the proofs and credentials carry them
    digests.py           the `sha256:` digest form, and the domain-separated digest
    card_proof.py        what the `org.kya-os/proof.v1` signatures cover
    audit_merkle.py      the RFC 9162 Merkle root, and its inclusion and consistency proofs
    signed_form.py       a credential's signed form, the credential and chain digests (7.8), and a hop's parent digest (6.2, 6.10)
    delegation_ref.py    the id a credential shows, and the reference it goes by (7.8)
    response_proof.py    a response proof, and the request and response it binds (7.3, 7.4)
    chain_binding.py     how a response proof stands against what its verifier holds (7.8)
    request_binding.py   how a holder's request proof stands against the delegation presented (7.8)
    request_proof.py     a request proof's signed form, and the digest a response proof names it by (7.8)
    delegation_cases.py  the cases the readings of 7.8 are held to beyond the vectors
    proof_cases.py       the cases a response proof is held to beyond the vectors
    status_list.py       a status list's authority, its proofs, its window and the bit an entry indexes
    attestation_proofs.py  the signatures of the credentials an entity-card-attestation vector carries
    attestation_codes.py   what each entity-card-attestation vector reports, by a second reading of the spec,
                         and whether a card proof verifies (SPEC-ENTITY-CARD.md 11.2)
    webvh_log.py         a did:webvh DID resolved from its log (SPEC-ENTITY-CARD.md 5.5)
    workload_codes.py    what each agent-deployment and workload-identity vector reports (SPEC-WORKLOAD.md)

    run:  python3 conformance/verify.py   (npm run conformance:verify:crosslang)
    exit: 0 on full parity, 1 on any mismatch.
"""

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Optional, Sequence

HERE = Path(__file__).resolve().parent

# The modules beside this script are imported from its directory, which is put on the path even
# where Python leaves it off (-I, -P), and a run leaves no bytecode cache there.
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True

from attestation_codes import caller_proof_did
from attestation_codes import mismatches as attestation_code_mismatches
from attestation_codes import normative_mismatches as attestation_normative_mismatches
from attestation_codes import reference_only_mismatches, with_reference
from attestation_proofs import mismatches as attestation_proof_mismatches
from audit_merkle import audit_root, audit_verify_consistency, audit_verify_inclusion
from base64url import b64url_nopad, padded_base64url_bytes
from card_proof import (card_proof_request_hash, card_proof_request_hash_binds, covered_claims,
                        http_signature_base, resolve_key, rfc7638_thumbprint)
from chain_binding import chain_binding
from delegation_cases import id_and_reference_cases_hold, signed_form_cases_hold
from digests import domain_digest
from ed25519 import ed25519_verify
from proof_cases import forgeries_hold, proof_cases_hold, signer_holds
from proof_key import verify_input as verify_proof_key_input
from request_binding import request_binding
from request_proof import request_proof_digest
from response_proof import jws_segment_json, proof_of_its_form
from signed_form import credential_digest, parent_commitment
from status_list import verify_input as verify_status_input
from strict_json import jcs, read_json
from webvh_log import issued_by_log, lists_assertion_key, verdict as webvh_verdict
from workload_codes import normative_mismatches as workload_normative_mismatches
from workload_codes import reference_mismatches as workload_reference_mismatches
from workload_codes import reference_only_mismatches as workload_reference_only_mismatches
from workload_codes import suite_files as workload_suite_files


# SPEC.md Appendix C.6: the first request proof of Appendix C.5, sent with its payload, and the
# digest a response proof names it by.
APPENDIX_C5_PROOF = {
    "jws": ("eyJhbGciOiJFZERTQSIsImtpZCI6ImRpZDprZXk6ejZNa3R3dXBkbUxYVlZxVHpDdzRpNDZyNHVHeW9zR1hSblIzWGpONFpxN29NTXN3I3o2"
            "TWt0d3VwZG1MWFZWcVR6Q3c0aTQ2cjR1R3lvc0dYUm5SM1hqTjRacTdvTU1zdyIsIm9yZy5reWEtb3MvZGVsZWdhdGlvbiI6InNoYTI1Njo1"
            "MmJmMTNiODk3MTdiY2VjMjJlMjMwZjc3MDQ3MWYwOTc0NmIwODFiN2Y3M2RhNDMwOTRjZDlhYWQ1MTFkYzFhIn0."
            "eyJhdWQiOiJkaWQ6d2ViOnNlcnZlci5leGFtcGxlLmNvbSIsImlzcyI6ImRpZDprZXk6ejZNa3R3dXBkbUxYVlZxVHpDdzRpNDZyNHVHeW9z"
            "R1hSblIzWGpONFpxN29NTXN3Iiwibm9uY2UiOiJibTl1WTJVdFl6VXRNREF3TURBd01RIiwicmVxdWVzdEhhc2giOiJzaGEyNTY6YzhmM2Q1"
            "OTk1OWM5MjQ3MjExZGU4Yzc2Yjk0ZWYxN2YwYzI3OWYwOTM2MjM1MGNlZDY3ZjY5ZWNkYjg5ZDZjNyIsInNlc3Npb25JZCI6Imt5YW9zX2M1"
            "LXNlc3Npb24iLCJzdWIiOiJkaWQ6a2V5Ono2TWt0d3VwZG1MWFZWcVR6Q3c0aTQ2cjR1R3lvc0dYUm5SM1hqTjRacTdvTU1zdyIsInRzIjox"
            "NzEwMjg4MDAwfQ."
            "wn1TFvrzCXbbYlB4f8q3g3JTJvVZOO7CzyutpqvVILWfAo1Xg-VXJZ1H0lbVgfi_ImIPdytpT561MBCOUqwtBw"),
    "meta": {
        "did": "did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw",
        "kid": "did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw#z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw",
        "ts": 1710288000,
        "nonce": "bm9uY2UtYzUtMDAwMDAwMQ",
        "audience": "did:web:server.example.com",
        "sessionId": "kyaos_c5-session",
        "requestHash": "sha256:c8f3d59959c9247211de8c76b94ef17f0c279f09362350ced67f69ecdb89d6c7",
    },
}
APPENDIX_C6_DIGEST = "sha256:ef206caa1f8334b640800ce100e087b4be6128ad7ae8080e7e7cc21c99473e16"


def read_vector_file(path: Path) -> dict:
    """A vector file, read as `read_json` reads: as JSON and nothing looser."""
    return read_json(path.read_text(encoding="utf-8"))


def positive_vector(vector_file: dict) -> dict:
    """The card-proof.json vector a conformant verifier MUST ACCEPT — the golden proof."""
    for vector in vector_file["vectors"]:
        if vector.get("expected") == "pass":
            return vector["input"]
    raise SystemExit("FAIL: card-proof.json has no positive (expected: pass) vector")


class ReadInput(dict):
    """A vector's input that keeps the name of each member a verdict reads."""

    def __init__(self, members: dict):
        super().__init__(members)
        self.read = set()

    def __getitem__(self, name):
        self.read.add(name)
        return super().__getitem__(name)

    def get(self, name, default=None):
        self.read.add(name)
        return super().get(name, default)


def vector_by_id(vector_file: dict, vector_id: str) -> dict:
    for vector in vector_file["vectors"]:
        if vector.get("id") == vector_id:
            return vector["input"]
    raise SystemExit(f"FAIL: no vector {vector_id!r}")


def verify_audit_vector(audit: dict) -> bool:
    """Independently verify one audit-integrity vector (JCS, domain digest, RFC 9162 Merkle proofs)."""
    try:
        leaves = audit["leaves"]
        inclusion = audit["inclusion"]
        consistency = audit["consistency"]
        if jcs(audit["event"]).decode("utf-8") != audit["eventCanonical"]:
            return False
        if domain_digest(b"org.kya-os.audit.event.v1\x00", audit["event"]) != audit["eventDigest"]:
            return False
        canonicalization = audit.get("canonicalization")
        if canonicalization is not None:
            if jcs(canonicalization["value"]).decode("utf-8") != canonicalization["canonical"]:
                return False
        if audit_root(leaves) != audit["root"]:
            return False
        if not audit_verify_inclusion(
            leaves[inclusion["leafIndex"]],
            inclusion["leafIndex"],
            len(leaves),
            audit["root"],
            inclusion["auditPath"],
        ):
            return False
        return audit_verify_consistency(
            consistency["oldSize"],
            len(leaves),
            consistency["oldRoot"],
            audit["root"],
            consistency["auditPath"],
        )
    except (KeyError, IndexError, TypeError, ValueError):
        return False


CORE_CHECK_LABELS = frozenset({
    "requestHash JCS+SHA-256 recompute",
    "requestHash of a call with no params, from the call as it travels",
    "detached EdDSA JWS over JCS(coveredClaims)",
    "RFC 9421 httpSig over the signature base",
    "RFC 7638 cnf.jkt thumbprint fusion",
    "audit event JCS canonical bytes",
    "domain-separated audit event digest",
    "RFC 9162 audit Merkle root",
    "RFC 9162 audit inclusion proof",
    "RFC 9162 audit consistency proof",
    "every audit-integrity vector has the verdict it expects",
    "delegation chain digest signed by an allowed call's proof",
    "delegation chain digest signed by a refusal's proof, held as a refusal",
    "re-issued hop under the same id changes the chain digest",
    "holder request proof naming the delegation presented beside it",
    "holder request proof naming another delegation, or one re-issued under the same id",
    "holder request proof stating no delegation, alone or beside one",
    "response proof that names the request proof its call carried, held to it",
    "response proof held to the request proof of another call with the same tool and arguments",
    "response proof that names no request proof, held to one",
    "response proof whose request proof digest was swapped after signing",
    "Entity Card response proof with no session names its request proof, and one that names neither is none",
})


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="KYA-OS independent cross-language conformance verifier")
    parser.add_argument(
        "--tier",
        choices=("core", "adversarial", "all"),
        default="all",
        help="Conformance tier to report: core | adversarial | all (default: all)",
    )
    args = parser.parse_args(argv)
    tier = args.tier
    core_ids = set(read_vector_file(HERE / "core-tier.json")["vectorIds"])

    vector_file = read_vector_file(HERE / "vectors" / "card-proof.json")
    vector = positive_vector(vector_file)
    proof = vector["proof"]
    jwks = vector["jwks"]  # the DID-keyed JWKS is embedded in the self-contained vector

    key = resolve_key(jwks, proof["kid"])
    pub = padded_base64url_bytes(key["x"])

    results = []

    # 1. Re-derive requestHash from JCS({method, params}) + SHA-256.
    recomputed = card_proof_request_hash(vector["request"])
    results.append(("requestHash JCS+SHA-256 recompute", recomputed == proof["requestHash"]))

    # 1b. A call with no params: its covered request is its method alone, read from the call as it
    #     travels (params holding only the _meta that carries the proof), and in 1.x the legacy form
    #     { method, params: {} } binds it too, but not a call whose params hold a member.
    def binds(vector_id: str) -> bool:
        item = vector_by_id(vector_file, "card-proof/" + vector_id)
        return card_proof_request_hash_binds(item["proof"]["requestHash"], item["request"])

    results.append(("requestHash of a call with no params, from the call as it travels", binds("no-params")))
    results.append(("1.x legacy requestHash over { method, params: {} } binds a call with no params",
                    binds("no-params-legacy-form")))
    results.append(("1.x legacy requestHash does not bind a call whose params hold a member",
                    not binds("legacy-form-with-params")))

    # 2. Verify the detached EdDSA JWS over JCS(coveredClaims).
    parts = proof["jws"].split(".")
    jws_ok = len(parts) == 3 and parts[1] == ""
    if jws_ok:
        signing_input = (parts[0] + "." + b64url_nopad(jcs(covered_claims(proof)))).encode("ascii")
        jws_ok = ed25519_verify(pub, signing_input, padded_base64url_bytes(parts[2]))
    results.append(("detached EdDSA JWS over JCS(coveredClaims)", jws_ok))

    # 3. Verify the RFC 9421 HTTP Message Signature sibling (raw Ed25519 over the signature base).
    http_ok = ed25519_verify(pub, http_signature_base(proof).encode("utf-8"),
                             padded_base64url_bytes(proof["httpSig"]))
    results.append(("RFC 9421 httpSig over the signature base", http_ok))

    # 4. Re-derive the RFC 7638 cnf.jkt thumbprint of the resolved key.
    results.append(("RFC 7638 cnf.jkt thumbprint fusion",
                    rfc7638_thumbprint(key) == proof.get("cnf", {}).get("jkt")))

    # 5. Every card-proof vector, positive AND negative, by the steps of SPEC-ENTITY-CARD.md 11.2.
    results.append(("every card-proof vector has the verdict it expects",
                    all((caller_proof_did(item["input"]) is not None) == (item["expected"] == "pass")
                        for item in vector_file["vectors"])))

    audit_file = read_vector_file(HERE / "vectors" / "audit-integrity.json")
    audit = vector_by_id(audit_file, "audit-integrity/rfc9162-three-leaf")
    audit_leaves = audit["leaves"]
    inclusion = audit["inclusion"]
    consistency = audit["consistency"]
    event_canonical = jcs(audit["event"])
    event_digest = domain_digest(b"org.kya-os.audit.event.v1\x00", audit["event"])
    results.append(("audit event JCS canonical bytes",
                    event_canonical.decode("utf-8") == audit["eventCanonical"]))
    canonicalization = audit.get("canonicalization")
    if canonicalization is not None:
        results.append(("full JCS value space (fractions, exponents, non-BMP keys)",
                        jcs(canonicalization["value"]).decode("utf-8") ==
                        canonicalization["canonical"]))
    results.append(("domain-separated audit event digest",
                    event_digest == audit["eventDigest"]))
    results.append(("RFC 9162 audit Merkle root",
                    audit_root(audit_leaves) == audit["root"]))
    results.append(("RFC 9162 audit inclusion proof",
                    audit_verify_inclusion(
                        audit_leaves[inclusion["leafIndex"]],
                        inclusion["leafIndex"], len(audit_leaves),
                        audit["root"], inclusion["auditPath"])))
    results.append(("RFC 9162 audit consistency proof",
                    audit_verify_consistency(
                        consistency["oldSize"], len(audit_leaves),
                        consistency["oldRoot"], audit["root"],
                        consistency["auditPath"])))
    results.append(("every audit-integrity vector has the verdict it expects",
                    all(verify_audit_vector(item["input"]) == (item["expected"] == "pass")
                        for item in audit_file["vectors"])))

    # Every status-list vector, positive AND negative, has an independently
    # derived verdict: authority, credential/list signatures, the list's
    # validity window, gzip and bit read.
    for path in sorted((HERE / "vectors").glob("*.json")):
        vector_set = read_vector_file(path)
        if vector_set.get("category") == "status-list":
            for item in vector_set["vectors"]:
                accepted = verify_status_input(item["input"], jcs, ed25519_verify)
                results.append((item["id"], accepted == (item["expected"] == "pass")))

    proof_file = read_vector_file(HERE / "vectors" / "signed-proof.json")

    def delegation_vector(name: str) -> dict:
        return vector_by_id(proof_file, "signed-proof/delegation-" + name)

    def binding(name: str) -> str:
        return chain_binding(delegation_vector(name))

    results.append(("delegation chain digest signed by an allowed call's proof",
                    binding("chain-binding") == "bound"))
    results.append(("same digest for a copy of the chain that differs in nothing signed",
                    binding("chain-reserialized") == "bound"))
    results.append(("delegation chain digest signed by a refusal's proof, held as a refusal",
                    binding("chain-refused") == "bound"))
    results.append(("refusal's proof held against its chain with no outcome stated is no acceptance",
                    binding("chain-refused-outcome-unstated") == "outcome"))
    results.append(("re-issued hop under the same id changes the chain digest",
                    binding("chain-substituted") == "mismatch"))
    results.append(("chain digest stripped from meta no longer matches the signed payload",
                    binding("chain-digest-stripped") == "invalid"))
    results.append(("proof that only names a credential binds no chain",
                    binding("chain-unbound") == "unbound"))
    results.append(("chain whose VC-JWT signature is not base64url has no digest to bind",
                    binding("chain-no-signed-form") == "no-signed-form"))
    results.append(("proof that binds a chain and names another of its credentials",
                    binding("ref-substituted") == "misnamed"))
    results.append(("proof that names its chain is no binding for another delegation of the same agent",
                    binding("chain-other-delegation") == "mismatch"))
    results.append(("refusal of a presented credential that does not verify binds that credential alone",
                    binding("chain-refused-leaf-alone") == "bound"))
    results.append(("credential id too long to record is named by its SHA-256",
                    binding("ref-digest-form") == "bound"))
    results.append(("credential nested 64 levels deep, as deep as one may be, is bound",
                    binding("chain-nested-at-bound") == "bound"))
    results.append(("credential nested 65 levels deep has no signed form, so no digest to bind",
                    binding("chain-nested-past-bound") == "no-signed-form"))
    results.append(("VC-JWT whose payload nests 64 levels deep is named by the id it shows",
                    binding("ref-jwt-nested-at-bound") == "bound"))
    results.append(("VC-JWT whose payload nests 65 levels deep shows no id, and is still digested",
                    binding("ref-jwt-nested-past-bound") == "bound"))
    results.append(("VC-JWT whose payload holds an integer of 4301 digits is read, and named by its id",
                    binding("ref-jwt-long-number") == "bound"))
    results.append(("VC-JWT whose payload holds the credential id twice is named by the last",
                    binding("ref-jwt-duplicate-id") == "bound"))
    results.append(("credential holding 9007199254740993.5, an integer above 2^53 - 1 once read, has no signed form",
                    binding("chain-number-read-as-binary64") == "no-signed-form"))
    results.append(("credential id U+001F, the last C0 control character, is named by its SHA-256",
                    binding("ref-control-at-bound") == "bound"))
    results.append(("credential id U+0020, the first character past the C0 controls, is named as it is",
                    binding("ref-control-past-bound") == "bound"))
    results.append(("credential id that reads as a digest and has one more character is named as it is",
                    binding("ref-digest-form-suffixed") == "bound"))
    results.append(("credential id holding a bidi override or a zero-width space is named by its SHA-256",
                    all(binding(name) == "bound" for name in ("ref-bidi-override", "ref-zero-width"))))
    results.append(("credential id holding a code point that renders as nothing by default is named by its SHA-256",
                    all(binding(name) == "bound" for name in (
                        "ref-grapheme-joiner", "ref-hangul-filler", "ref-variation-selector",
                        "ref-variation-selector-supplement"))))
    results.append(("credential id that is the word unknown is named by its SHA-256",
                    binding("ref-unknown") == "bound"))
    results.append(("credential object whose issuer signed a __proto__ member is digested with it",
                    binding("chain-proto-member") == "bound"))

    # The proof as received: each segment of its JWS read as RFC 7515 section 2 writes base64url,
    # every claim of its meta held to the payload its signature covers, and the request it binds
    # held to the one the verifier sent.
    results.append(("JWS segment with characters outside base64url, or in the base64 alphabet, is none",
                    all(binding(name) == "invalid" for name in (
                        "proof-signature-stray-character", "proof-signature-stray-characters",
                        "proof-signature-base64", "proof-header-non-ascii"))))
    results.append(("JWS segment holding white space, or padded, is none",
                    all(binding(name) == "invalid" for name in (
                        "proof-signature-white-space", "proof-signature-padded"))))
    results.append(("JWS of four segments is no JWS",
                    binding("proof-fourth-segment") == "invalid"))
    results.append(("claim of meta altered after signing breaks the signature, whichever claim it is",
                    all(binding(name) == "invalid" for name in (
                        "proof-request-hash-altered", "proof-nonce-altered", "proof-session-altered"))))
    results.append(("proof held against another request than the one it binds",
                    binding("proof-request-substituted") == "request"))
    results.append(("JWS header that names another algorithm than EdDSA makes no proof",
                    binding("proof-header-algorithm") == "invalid"))
    results.append(("JWS header that names another key than meta.kid makes no proof",
                    binding("proof-header-key") == "invalid"))
    results.append(("kid that names a key of another DID than meta.did makes no proof",
                    binding("proof-signer-of-another-did") == "invalid"))
    results.append(("request with no params is bound by its method alone",
                    binding("proof-request-without-params") == "bound"))
    # A vector passes exactly when the proof is bound to the chain held, or no chain is held.
    results.append(("every signed-proof vector has the verdict it expects",
                    all((chain_binding(vector["input"]) in ("bound", "no-chain")) == (vector["expected"] == "pass")
                        for vector in proof_file["vectors"])))

    # A hop's commitment to its parent (SPEC.md 6.10): the 7.8 digest of the hop before it, and
    # none on the root. The card and the rest of its chain's rules are the TypeScript reference's.
    card_file = read_vector_file(HERE / "vectors" / "entity-card.json")

    def hop_chain(name: str) -> list:
        return vector_by_id(card_file, "entity-card/" + name)["accountability"]["chain"]

    committed = next(vector for vector in card_file["vectors"] if vector["id"] == "entity-card/hop-parent-digest")
    committed_root = hop_chain("hop-parent-digest")[0]
    results.append(("hop's parent digest is the 7.8 digest of a root whose 89-character proofValue is read as base64",
                    parent_commitment(hop_chain("hop-parent-digest")) == "committed" and
                    len(committed_root["proof"]["proofValue"]) == 89 and
                    credential_digest(committed_root) in committed["description"]))
    results.append(("hop under a root issued again under the same id states another root's digest",
                    parent_commitment(hop_chain("hop-parent-digest-reissued-root")) == "mismatch"))
    results.append(("root that states a parent digest",
                    parent_commitment(hop_chain("root-states-parent-digest")) == "root-states"))
    results.append(("hop that states no parent digest is held to none",
                    parent_commitment(hop_chain("hop-parent-digest-absent")) == "uncommitted"))
    results.append(("root that states a parent digest as null states one",
                    parent_commitment(hop_chain("root-states-parent-digest-null")) == "root-states"))
    results.append(("hop that states a parent digest as null states one that is not its parent's",
                    parent_commitment(hop_chain("hop-parent-digest-null")) == "mismatch"))

    # The same commitment in the base profile (SPEC.md 6.2), where a credential holds the member in
    # the delegation record its subject carries: each chain is its ancestors, root first, and its leaf.
    commitment_file = read_vector_file(HERE / "vectors" / "delegation-chain-parent-commitment.json")

    def base_chain(name: str) -> list:
        chain = vector_by_id(commitment_file, "delegation-chain/parent-digest-" + name)
        return [*chain.get("ancestors", []), chain["leaf"]]

    base_committed = next(vector for vector in commitment_file["vectors"]
                          if vector["id"] == "delegation-chain/parent-digest-committed")
    results.append(("base profile re-delegation's parent digest is the 7.8 digest of its parent",
                    parent_commitment(base_chain("committed")) == "committed" and
                    credential_digest(base_chain("committed")[0]) in base_committed["description"]))
    results.append(("base profile re-delegation under a parent issued again under the same id states another parent's digest",
                    parent_commitment(base_chain("reissued-parent")) == "mismatch"))
    results.append(("base profile re-delegation that states no parent digest is held to none",
                    parent_commitment(base_chain("absent")) == "uncommitted"))
    results.append(("base profile re-delegation that states a parent digest as null states one that is not its parent's",
                    parent_commitment(base_chain("null")) == "mismatch"))
    results.append(("base profile delegation with no parent that states a parent digest",
                    parent_commitment(base_chain("on-root")) == "root-states"))

    # A holder's request proof, held to the delegation its call presented (SPEC.md 7.8): the
    # statement of the protected header its signature covers, and the names its payload signs.
    request_file = read_vector_file(HERE / "vectors" / "signed-proof-request-binding.json")

    def request(name: str, requires=None) -> str:
        return request_binding(vector_by_id(request_file, "signed-proof/request-binding-" + name), requires)

    results.append(("request proof that states the digest of the credential its call presents, an object or a VC-JWT",
                    request("named") == "bound" and request("named-vc-jwt") == "bound"))
    results.append(("request proof beside a copy of the credential it names that differs in nothing signed",
                    request("reserialized") == "bound"))
    results.append(("request proof beside another delegation of its holder, one issued again under the same id, or the same one in another form",
                    all(request(name) == "mismatch" for name in (
                        "other-delegation", "reissued-under-same-id", "other-form"))))
    results.append(("request proof that states none, for a call that presents no delegation",
                    request("none") == "bound"))
    results.append(("request proof that names no credential is refused by a verifier that requires one, and bound by one that does not",
                    request("none-beside-delegation") == "none-stated"
                    and request("unnamed-beside-delegation") == "unnamed"
                    and request("unnamed") == "unnamed"
                    and all(request(name, requires=False) == "bound" for name in (
                        "none-beside-delegation", "unnamed-beside-delegation", "unnamed"))))
    results.append(("statement that is neither a credential digest nor none is malformed",
                    all(request(name) == "malformed" for name in (
                        "statement-not-lowercase", "statement-not-a-string"))))
    results.append(("statement changed or removed after signing breaks the signature",
                    all(request(name) == "invalid" for name in ("statement-altered", "statement-stripped"))))
    results.append(("of statements that share the parameter's name the last is read",
                    request("statement-duplicated") == "mismatch"))
    results.append(("request proof that also signs the delegationRef of another credential",
                    request("payload-names-another") == "misnamed"))
    # A vector that does not ask for a verifier that requires naming has the same verdict under one.
    results.append(("every request-binding vector has the verdict it expects, and one that names no policy has it under both",
                    all((request_binding(vector["input"]) == "bound") == (vector["expected"] == "pass")
                        and ("requestBinding" in vector["input"]["expected"]
                             or request_binding(vector["input"], requires=True) == request_binding(vector["input"], requires=False))
                        for vector in request_file["vectors"])))

    # A response proof that names the request proof its call carried (SPEC.md 7.8), held to the
    # request proof the caller sent, of the session form or the Entity Card form.
    response_proof_file = read_vector_file(HERE / "vectors" / "signed-proof-response-proof.json")

    def response_proof(name: str) -> str:
        return chain_binding(vector_by_id(response_proof_file, "signed-proof/response-proof-" + name))

    results.append(("response proof that names the request proof its call carried, held to it",
                    response_proof("own") == "no-chain" and response_proof("identical-call-own") == "no-chain"))
    results.append(("response proof held to the request proof of another call with the same tool and arguments",
                    all(response_proof(name) == "request-proof" for name in (
                        "identical-call", "identical-call-crossed", "card-identical-call",
                        "delegation-chain-other-call", "refused-other-call"))))
    results.append(("response proof that names no request proof, held to one",
                    response_proof("unbound") == "request-proof-unbound"))
    results.append(("response proof whose request proof digest was swapped after signing",
                    response_proof("digest-swapped") == "invalid"))
    results.append(("response proof that names its request proof and the chain, allowed or refused",
                    response_proof("delegation-chain") == "bound" and response_proof("refused") == "bound"))
    results.append(("Entity Card response proof with no session names its request proof, and one that names neither is none",
                    response_proof("card") == "no-chain" and response_proof("card-names-neither") == "invalid"))
    results.append(("request proof sent detached, or with the spare bits of its signature set, has one digest",
                    all(response_proof(name) == "no-chain" for name in ("detached", "spare-bits", "card-spare-bits"))))
    results.append(("request proof padded, with white space, or a Card proof with a payload segment, has no signed form",
                    all(response_proof(name) == "request-proof" for name in ("padded", "white-space", "card-attached"))))
    results.append(("SPEC.md Appendix C.6: the digest of the first request proof of Appendix C.5",
                    request_proof_digest(APPENDIX_C5_PROOF) == APPENDIX_C6_DIGEST))
    results.append(("every response proof vector has the verdict it expects",
                    all((chain_binding(vector["input"]) in ("bound", "no-chain")) == (vector["expected"] == "pass")
                        for vector in response_proof_file["vectors"])))

    relationship_file = read_vector_file(HERE / "vectors" / "signed-proof-key-relationship.json")
    results.append(("every detached proof key-relationship vector has the verdict it expects",
                    all(verify_proof_key_input(vector["input"]) == (vector["expected"] == "pass")
                        for vector in relationship_file["vectors"])))

    # A verifier that ran out of stack says so, and gives no verdict. Nothing a credential
    # holds can bring that about, since it is counted first, so it is brought about here.
    class OutOfStack(dict):
        def get(self, key, default=None):
            raise RecursionError

    results.append(("verifier that ran out of stack reports a fault, which is no verdict",
                    chain_binding(OutOfStack()) == "fault"))

    def restated(name: str, part: str, **members) -> str:
        """The verdict on a vector whose proof `meta`, or whose `expected`, states `members`."""
        vector = read_json(json.dumps(delegation_vector(name)))
        (vector["proof"]["meta"] if part == "meta" else vector["expected"]).update(members)
        return chain_binding(vector)

    # A claim `meta` gives as an empty string is one the signature does not cover, so it says
    # what leaving it out says. An outcome asked for as an empty string is asked for all the
    # same, and no proof states it.
    results.append(("empty delegationRef in meta names no credential, as leaving it out does",
                    restated("ref-jwt-nested-past-bound", "meta", delegationRef="") == "bound"))
    results.append(("outcome asked for as an empty string is asked for, and no proof states it",
                    restated("chain-binding", "expected", outcome="") == "outcome"))
    # A chain or an outcome the verifier gives as null is none: the chain is compared with
    # nothing, and no outcome is asked for. A claim `meta` gives as null, or out of its form,
    # makes no proof, as a proof that does not match its schema is none.
    results.append(("chain given as null is no chain, and asks no outcome of the proof",
                    restated("chain-binding", "expected", delegationChain=None) == "no-chain"
                    and restated("chain-refused", "expected", delegationChain=None) == "no-chain"
                    and restated("chain-refused", "expected", delegationChain=None,
                                 outcome=None) == "no-chain"
                    and restated("chain-refused", "expected", outcome=None) == "outcome"))
    # Each claim is one the signed payload of that vector leaves out, so it is its form alone
    # that makes no proof of it.
    results.append(("claim in meta given as null, or out of its form, makes no proof",
                    all(restated(name, "meta", **{claim: value}) == "invalid"
                        for name, claim, value in (
                            ("chain-unbound", "delegationChainDigest", None),
                            ("chain-unbound", "delegationChainDigest", ""),
                            ("ref-jwt-nested-past-bound", "delegationRef", None),
                            ("chain-unbound", "outcome", None),
                            ("chain-unbound", "outcome", "")))))
    # The forms are those schemas/detached-proof.json gives: a digest of exactly 64 lowercase
    # hex digits after `sha256:`, a reference that is a string, the empty one included, and
    # an outcome the schema lists. No vector signs a claim out of its form, so they are held
    # to it here, and signed in the cases of proof_cases.py.
    digest_of_form = "sha256:" + "0" * 64
    bound_proof = delegation_vector("chain-binding")["proof"]

    def of_its_form(**members) -> bool:
        return proof_of_its_form({**bound_proof, "meta": {**bound_proof["meta"], **members}})

    results.append(("claims in meta are held to the forms the proof schema gives them",
                    all(of_its_form(**members) for members in (
                        {},
                        {"delegationChainDigest": digest_of_form, "delegationRef": ""},
                        *({"outcome": outcome} for outcome in
                          ("allowed", "denied", "step_up_required", "needs_authorization"))))
                    and not any(of_its_form(**members) for members in (
                        {"delegationChainDigest": digest_of_form + "0"},
                        {"delegationChainDigest": "sha256:" + "0" * 63 + "A"},
                        {"delegationRef": 7},
                        {"outcome": "Allowed"}))))
    results.append(("signer of the proof cases gives the keys and signatures RFC 8032 gives",
                    signer_holds()))
    results.append(("forgeries of the proof cases satisfy the verification equation under their keys",
                    forgeries_hold(delegation_vector("chain-binding"))))
    results.append(("response proofs are held to what the TypeScript reference holds them to",
                    proof_cases_hold(delegation_vector("chain-binding"),
                                     delegation_vector("proof-request-without-params"))))

    # JSON is read as JSON and nothing looser wherever it is read: in a vector file, in a
    # segment of a proof's JWS, here a payload that holds NaN, and in a VC-JWT payload (among
    # the ids further down).
    def not_json(read) -> bool:
        try:
            read()
        except ValueError as error:
            return str(error).endswith("is not JSON")
        return False

    with tempfile.TemporaryDirectory() as scratch:
        loose = Path(scratch) / "vectors.json"
        loose.write_text('{"vectors": [], "weight": NaN}', encoding="utf-8")
        loose_file_refused = not_json(lambda: read_vector_file(loose))
    results.append(("NaN and Infinity are not JSON, in a vector file or in what a proof signs",
                    all(not_json(lambda text=text: read_json(text))
                        for text in ('{"n":NaN}', '{"n":Infinity}', '{"n":-Infinity}'))
                    and read_json('{"n":1e2}') == {"n": 100.0}
                    and loose_file_refused
                    and not_json(lambda: jws_segment_json("eyJvdXRjb21lIjpOYU59"))))

    # Of the members of one object that share a name the last is read (7.8), as JSON.parse
    # reads it, at any depth: in a VC-JWT payload (among the ids further down) and in a
    # credential object (among the digests).
    results.append(("of members that share a name the last is read, as SPEC.md 7.8 reads them",
                    read_json('{"a":1,"b":{"c":2,"c":3},"a":[4]}') == {"a": [4], "b": {"c": 3}}))

    # The tables of delegation_cases.py, which the TypeScript tests hold their reading to as well.
    results.append(("values that have no signed form are refused a digest",
                    signed_form_cases_hold()))
    results.append(("credential ids are read, and referred to, as 7.8 has them",
                    id_and_reference_cases_hold()))

    # did:webvh (SPEC-ENTITY-CARD.md 5.5): each resolution vector read by webvh_log.py, every
    # negative for the reason it was made for.
    webvh_file = read_vector_file(HERE / "vectors" / "did-webvh-resolution.json")

    def webvh(name: str) -> str:
        return webvh_verdict(vector_by_id(webvh_file, "did-webvh-resolution/" + name))

    def webvh_reasons(**expected: str) -> bool:
        return all(webvh(name.replace("_", "-")) == reason for name, reason in expected.items())

    def webvh_without_did_web(name: str) -> str:
        """The reason of a vector whose did:web document of the DID's location lists the key: `read-did-web`
        when the verdict read that document, or it lists no key, so the reason alone is not why."""
        members = vector_by_id(webvh_file, "did-webvh-resolution/" + name)
        if not lists_assertion_key(members["didWebDocument"], members["key"]):
            return "read-did-web"
        vector_input = ReadInput(members)
        reason = webvh_verdict(vector_input)
        return "read-did-web" if "didWebDocument" in vector_input.read else reason

    results.append(("did:webvh log held whole: SCID, hash chain, each proof under the update keys in force",
                    webvh_reasons(valid="resolved", valid_bare_host="resolved", prerotation_honoured="resolved")))
    results.append(("did:webvh log whose first entry does not hash to the SCID the DID names",
                    webvh_reasons(bad_scid="scid", scid_of_another_did="scid")))
    results.append(("did:webvh entry that does not hash to its versionId, or whose proof does not verify",
                    webvh_reasons(broken_hash_chain="hash-chain", bad_entry_proof="proof")))
    results.append(("did:webvh entry signed by a key not in force, rotated out, or not committed to",
                    webvh_reasons(update_key_not_in_force="update-key", update_key_rotated_out="update-key",
                                  prerotation_broken="prerotation")))
    results.append(("did:webvh entry made no later than the one before it",
                    webvh_reasons(version_time_not_increasing="version-time")))
    results.append(("did:webvh key rotated out verifies only evidence signed while it was in force",
                    webvh_reasons(rotated_key_live="key", rotated_key_signed_before="resolved",
                                  rotated_key_signed_after="key", signed_before_genesis="not-in-force")))
    results.append(("did:webvh log older than one seen, or rewritten at a version seen",
                    webvh_reasons(rollback="rollback", fork="fork", extends_seen="resolved")))
    results.append(("did:webvh deactivation once seen is never rolled back",
                    webvh_reasons(deactivated_rolled_back="rollback")))
    results.append(("did:webvh log cut back is refused at a signing time too",
                    webvh_reasons(rollback_signed_at="rollback")))
    results.append(("did:webvh log of more than 1,000 entries is refused",
                    webvh_reasons(log_too_long="too-long")))
    results.append(("did:webvh log with a blank line is refused",
                    webvh_reasons(log_blank_line="malformed")))
    results.append(("did:webvh witness threshold met, and witnesses a verifier requires",
                    webvh_reasons(witnessed="resolved", witness_approval_missing="witness",
                                  witness_file_missing="unavailable", require_witnesses_unwitnessed="no-witnesses")))
    results.append(("did:webvh DID deactivated verifies only evidence signed before",
                    webvh_reasons(deactivated="deactivated", deactivated_signed_before="resolved",
                                  deactivated_signed_after="deactivated")))
    results.append(("did:webvh DID never resolves through the did:web DID of its location",
                    webvh_without_did_web("parallel-did-web-only") == "unavailable"
                    and webvh_without_did_web("also-known-as-joins-nothing") == "key"))
    results.append(("every did-webvh-resolution vector has the verdict it expects",
                    all((webvh_verdict(item["input"]) == "resolved") == (item["expected"] == "pass")
                        for item in webvh_file["vectors"])))

    webvh_chain_file = read_vector_file(HERE / "vectors" / "delegation-chain-webvh.json")

    def issued(name: str) -> str:
        item = vector_by_id(webvh_chain_file, "delegation-chain/did-webvh-" + name)
        return issued_by_log(item["leaf"], item["didLogs"])

    results.append(("delegation of a did:webvh issuer verified with the key its log lists now, and no other",
                    issued("issuer") == "verified" and issued("issuer-rotated-key") == "proof"
                    and issued("issuer-tampered-log") == "proof" and issued("issuer-signed-as-did-web") == "key"))

    webvh_proof_file = read_vector_file(HERE / "vectors" / "card-proof-webvh.json")

    def card_proof_signed(name: str) -> bool:
        item = vector_by_id(webvh_proof_file, "card-proof/" + name)
        signed = item["proof"]
        head, empty, signature = (signed["jws"].split(".") + ["", "", ""])[:3]
        signing_input = (head + "." + b64url_nopad(jcs(covered_claims(signed)))).encode("ascii")
        key = padded_base64url_bytes(resolve_key(item["jwks"], signed["kid"])["x"])
        return (empty == "" and card_proof_request_hash(item["request"]) == signed["requestHash"]
                and ed25519_verify(key, signing_input, padded_base64url_bytes(signature)))

    def kid_names_proof_did(name: str) -> bool:
        signed = vector_by_id(webvh_proof_file, "card-proof/" + name)["proof"]
        return signed["kid"].split("#")[0] == signed["did"]

    results.append(("card proof whose kid is a did:webvh DID URL, and not one of the did:web DID of its location",
                    card_proof_signed("did-webvh-kid") and kid_names_proof_did("did-webvh-kid")
                    and card_proof_signed("did-webvh-kid-of-parallel-did-web")
                    and not kid_names_proof_did("did-webvh-kid-of-parallel-did-web")))

    attestation_vectors = read_vector_file(HERE / "vectors" / "entity-card-attestation.json")
    # The reference suite (conformance/reference/, not normative): the reference's report of the
    # normative suite's vectors, and the vectors it alone holds.
    attestation_reference = read_vector_file(HERE / "reference" / "entity-card-attestation.json")
    reference_suite = with_reference(attestation_vectors, attestation_reference)
    attestation_mismatches = attestation_proof_mismatches(reference_suite)
    for mismatch in attestation_mismatches:
        print(f"  entity-card-attestation: {mismatch}", file=sys.stderr)
    results.append(("entity-card attestation credentials: every eddsa-jcs-2022 proof and JWT signature verifies, but those made not to",
                    not attestation_mismatches))
    code_mismatches = attestation_normative_mismatches(attestation_vectors) + reference_only_mismatches(attestation_reference)
    for mismatch in code_mismatches:
        print(f"  entity-card-attestation: {mismatch}", file=sys.stderr)
    results.append(("entity-card attestation codes: each vector's verdicts, requirements and the codes the normative suite allows, by a second reading of the specification",
                    not code_mismatches))
    reference_mismatches = attestation_code_mismatches(reference_suite)
    for mismatch in reference_mismatches:
        print(f"  entity-card-attestation (reference suite): {mismatch}", file=sys.stderr)
    results.append(("entity-card attestation codes, reference suite: each code the reference gives, by the same reading",
                    not reference_mismatches))

    # SPEC-WORKLOAD.md: workload_codes.py reads each agent-deployment vector, and each
    # workload-identity vector but those of an X.509-SVID, which the standard library cannot parse.
    workload_found = {}
    for category in ("agent-deployment", "workload-identity"):
        workload_vectors, workload_reference = workload_suite_files(category)
        workload_found[category] = (
            workload_normative_mismatches(workload_vectors) + workload_reference_only_mismatches(workload_reference),
            workload_reference_mismatches(with_reference(workload_vectors, workload_reference)))
        for suite, found in zip(("", " (reference suite)"), workload_found[category]):
            for mismatch in found:
                print(f"  {category}{suite}: {mismatch}", file=sys.stderr)
    results.append(("agent-deployment codes: each credential's eddsa-jcs-2022 proof, verdict, verified deployment and the codes the normative suite allows, by a second reading of SPEC-WORKLOAD.md 4 to 6",
                    not workload_found["agent-deployment"][0]))
    results.append(("agent-deployment codes, reference suite: each code the reference gives, and no DID document read for a credential it refuses on its face",
                    not workload_found["agent-deployment"][1]))
    results.append(("workload-identity codes: each JWT-SVID, and WIT with its WPT, its RSA or Ed25519 signature, verdict, identity and the codes the normative suite allows, by a second reading of SPEC-WORKLOAD.md 3",
                    not workload_found["workload-identity"][0]))
    results.append(("workload-identity codes, reference suite: each code the reference gives, by the same reading",
                    not workload_found["workload-identity"][1]))

    if tier == "core":
        shown_results = [(label, passed) for label, passed in results if label in CORE_CHECK_LABELS or label in core_ids]
    elif tier == "adversarial":
        shown_results = [(label, passed) for label, passed in results if label not in CORE_CHECK_LABELS and label not in core_ids]
    else:
        shown_results = results

    tier_suffix = "" if tier == "all" else f", tier={tier}"
    print(f"KYA-OS cross-language verifier (Python {sys.version.split()[0]}, stdlib-only{tier_suffix})")
    print(f"  proof: {proof['prf']}  did: {proof['did']}")
    for label, ok in shown_results:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    ok = all(ok for _, ok in shown_results)
    print(f"RESULT: {'PASS - cross-language JCS + Ed25519 parity confirmed' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
