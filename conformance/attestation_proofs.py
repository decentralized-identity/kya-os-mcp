"""The signatures of the credentials an `entity-card-attestation.json` vector carries
(SPEC-ENTITY-CARD.md 4.1.2 rule 5), checked with no code of the TypeScript reference.

A credential as an object carries one `DataIntegrityProof` of the `eddsa-jcs-2022` cryptosuite: its
signature is over the SHA-256 of the proof's configuration, the proof without its `proofValue`,
then the SHA-256 of the credential without its proof, each in its RFC 8785 form, the credential's
`@context` replaced by the proof's when the proof states one, which the credential's must start
with (VC-DI-EDDSA 3.3.2). A Card's credential is written as RFC 8785 writes it, an integer beyond
2^53 - 1 among them, as the reference's RFC_8785 writes it (attestation-credential.ts). A
credential as a JWT is signed over its first two segments with the alg `EdDSA` or `Ed25519`
(RFC 9864). Each is checked under the key of its issuer its `verificationMethod` or `kid` names, a
DID URL of the issuer or a fragment of one, or, for a JWT that names none, the first key its
issuer's DID document lists under `assertionMethod`: a did:key from the DID itself, any other DID
from the vector's `didDocuments`, where the key is the one the first of `publicKeyJwk`,
`publicKeyMultibase` and `publicKeyBase58` the method states gives, in that order (4.1.2 rule
5(l)). A key of
another DID, a member that states no Ed25519 key in its form, or a key of small order (ed25519.py)
verifies nothing.

What is checked is whether the signature verifies, not whether the verifier may accept the
credential: a proof made for another purpose, or under a key listed only for authentication,
verifies here and is refused by the rules this does not read.
"""

import base64
import hashlib

from base64url import jws_segment_bytes, padded_base64url_bytes, strict_base64url_bytes
from ed25519 import ed25519_equation_holds, ed25519_verify
from strict_json import jcs, read_json

_BASE58BTC = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

# The vectors made so that a credential they carry does not verify, by where it is carried, and why.
# Every other credential of the file, its status lists included, must verify.
MADE_NOT_TO_VERIFY = {
    "entity-card/attestation-string-lone-surrogate": ("attestations[0]", "it holds a lone surrogate, so it has no RFC 8785 form"),
    "entity-card/attestation-forged": ("attestations[0]", "it is signed under a key of another DID"),
    "entity-card/attestation-forged-expired": ("attestations[0]", "it is signed under a key of another DID"),
    "entity-card/attestation-proof-no-purpose": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-altered": ("attestations[0]", "it was changed after signing"),
    "entity-card/attestation-jwt-alg-not-eddsa": ("attestations[0]", "its alg is ES256"),
    "entity-card/attestation-jwt-alg-before-resolution": ("attestations[0]", "its alg is ES256"),
    "entity-card/attestation-jwt-kid-before-resolution": ("attestations[0]", "its kid is a key of another DID"),
    "entity-card/attestation-jwt-kid-bare-fragment-before-resolution": ("attestations[0]", "its kid is a fragment with no #, and its issuer's DID document is not served"),
    "entity-card/attestation-jwt-kid-query-before-resolution": ("attestations[0]", "its kid states a query, and its issuer's DID document is not served"),
    "entity-card/attestation-jwt-kid-host-case-before-resolution": ("attestations[0]", "its kid spells its issuer's host in upper case, and that DID document is not served"),
    "entity-card/attestation-jwt-crit-b64-before-resolution": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-jwt-b64-before-resolution": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-jwt-signature-short-before-resolution": ("attestations[0]", "its signature is 32 bytes, and its issuer's DID document is not served"),
    "entity-card/attestation-jwt-signature-empty-before-resolution": ("attestations[0]", "its signature is empty, and its issuer's DID document is not served"),
    "entity-card/attestation-proof-cryptosuite-before-resolution": ("attestations[0]", "its cryptosuite is ecdsa-rdfc-2019"),
    "entity-card/attestation-proof-purpose-before-resolution": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-proof-key-of-other-did-before-resolution": ("attestations[0]", "its verificationMethod is a key of another DID"),
    "entity-card/attestation-proof-value-before-resolution": ("attestations[0]", "its proofValue is base64url multibase, not base58btc"),
    "entity-card/attestation-proof-previous-proof-before-resolution": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-proof-key-query-before-resolution": ("attestations[0]", "its verificationMethod states a query, and its issuer's DID document is not served"),
    "entity-card/attestation-proof-key-no-fragment-before-resolution": ("attestations[0]", "its verificationMethod names no key, and its issuer's DID document is not served"),
    "entity-card/attestation-proof-key-empty-fragment-before-resolution": ("attestations[0]", "its verificationMethod has an empty fragment, and its issuer's DID document is not served"),
    "entity-card/attestation-proof-key-fragment-space-before-resolution": ("attestations[0]", "its verificationMethod's fragment holds a space, and its issuer's DID document is not served"),
    "entity-card/attestation-proof-key-fragment-second-hash-before-resolution": ("attestations[0]", "its verificationMethod's fragment holds a second #, and its issuer's DID document is not served"),
    "entity-card/attestation-proof-created-before-resolution": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-proof-created-date-only": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-jwt-no-kid-second-key": ("attestations[0]", "it is signed under the second assertionMethod key"),
    "entity-card/attestation-key-p256": ("attestations[0]", "the key it names is a P-256 key"),
    "entity-card/attestation-proof-set-only-other-suite": ("attestations[0]", "its proof set holds no eddsa-jcs-2022 proof"),
    "entity-card/attestation-proof-set-empty": ("attestations[0]", "its proof set is empty"),
    "entity-card/attestation-proof-set-member-not-object": ("attestations[0]", "its proof set holds a member that is not an object"),
    "entity-card/attestation-proof-set-before-resolution": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-proof-set-first-check-decides": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-proof-set-first-check-decides-reversed": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-proof-set-one-fails": ("attestations[0]", "one proof of its set carries the other's signature"),
    "entity-card/attestation-proof-set-key-before-signature": ("attestations[0]", "one proof of its set is under a key its issuer does not list"),
    "entity-card/attestation-proof-set-key-before-signature-reversed": ("attestations[0]", "one proof of its set is under a key its issuer does not list"),
    "entity-card/attestation-context-true-signed-as-one": ("attestations[0]", "its @context states true where its proof's states 1, so the proof's is not the start of its own"),
    "entity-card/attestation-issuer-did-key-p256": ("attestations[0]", "its issuer is a did:key that does not decode to an Ed25519 key, so it has no key"),
    "entity-card/attestation-jwt-issuer-did-key-p256": ("attestations[0]", "its issuer is a did:key that does not decode to an Ed25519 key, so it has no key"),
    "entity-card/attestation-issuer-did-key-x25519": ("attestations[0]", "its issuer is a did:key that does not decode to an Ed25519 key, so it has no key"),
    "entity-card/attestation-issuer-did-key-ed25519-short": ("attestations[0]", "its issuer is a did:key that does not decode to an Ed25519 key, so it has no key"),
    "entity-card/attestation-issuer-did-key-ed25519-long": ("attestations[0]", "its issuer is a did:key that does not decode to an Ed25519 key, so it has no key"),
    "entity-card/attestation-issuer-did-key-not-base58": ("attestations[0]", "its issuer is a did:key that does not decode to an Ed25519 key, so it has no key"),
    "entity-card/attestation-jwt-issuer-did-key-not-base58": ("attestations[0]", "its issuer is a did:key that does not decode to an Ed25519 key, so it has no key"),
    "entity-card/attestation-issuer-did-key-not-base58btc": ("attestations[0]", "its issuer is a did:key that does not decode to an Ed25519 key, so it has no key"),
    "entity-card/attestation-key-small-order": ("attestations[0]", "the key it names is of small order"),
    "entity-card/attestation-key-small-order-non-canonical": ("attestations[0]", "the key it names is of small order, encoded non-canonically"),
    "entity-card/attestation-key-no-point": ("attestations[0]", "the key it names encodes no point"),
    "entity-card/attestation-jwt-key-p256": ("attestations[0]", "the key its kid names is a P-256 key"),
    "entity-card/attestation-jwt-key-small-order": ("attestations[0]", "the key its kid names is of small order"),
    "entity-card/attestation-jwt-key-small-order-non-canonical": ("attestations[0]", "the key its kid names is of small order, encoded non-canonically"),
    "entity-card/attestation-jwt-key-no-point": ("attestations[0]", "the key its kid names encodes no point"),
    "entity-card/attestation-issuer-not-listed": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-status-list-forged": ("statusLists[https://kyb.example/credentials/status/6]", "the list names the KYB issuer and is signed under a key of another DID"),
    "entity-card/attestation-required-non-transient-first": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-unknown-kind-alone": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-unknown-kind-beside-met": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-legacy-identity-verification": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-status-no-type": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-status-no-purpose": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-status-type-empty": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-issuer-not-normal-form": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-issuer-webvh-not-normal-form": ("attestations[0]", "its issuer's DID log is not served"),
    "entity-card/attestation-type-no-verifiable-credential": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-issuer-not-a-did": ("attestations[0]", "its issuer is a URL, not a DID, so no key of it is listed"),
    "entity-card/attestation-subject-not-a-did": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-subject-array-of-two": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-v2-valid-until-no-offset": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-v1-expiration-date-no-offset": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-proof-expires-date-only": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-proof-expires-number": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-jwt-exp-not-numeric-date": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-jwt-nbf-not-numeric-date": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-provider-empty": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-issuer-percent-encoded": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-jwt-kid-hash-alone-before-resolution": ("attestations[0]", "its kid names no key, and its issuer's DID document is not served"),
    "entity-card/attestation-jwt-kid-empty-fragment-before-resolution": ("attestations[0]", "its kid has an empty fragment, and its issuer's DID document is not served"),
    "entity-card/attestation-jwt-kid-fragment-space-before-resolution": ("attestations[0]", "its kid's fragment holds a space, and its issuer's DID document is not served"),
    "entity-card/attestation-jwt-kid-fragment-second-hash-before-resolution": ("attestations[0]", "its kid's fragment holds a second #, and its issuer's DID document is not served"),
    "entity-card/attestation-v2-valid-until-unicode-digits": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-jwt-kid-number-before-resolution": ("attestations[0]", "its kid is a number, and its issuer's DID document is not served"),
    "entity-card/attestation-nesting-65-before-resolution": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-jwt-nesting-65-before-resolution": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-proof-context-unstated": ("attestations[0]", "its proof states no @context, and the configuration signed held the credential's"),
    "entity-card/attestation-proof-purpose-and-value-before-resolution": ("attestations[0]", "its proofValue is base64url multibase, and its issuer's DID document is not served"),
    "entity-card/attestation-proof-previous-and-purpose-before-resolution": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-no-proof": ("attestations[0]", "it states no proof, and its issuer's DID document is not served"),
    "entity-card/attestation-proof-null": ("attestations[0]", "its proof is null"),
    "entity-card/attestation-status-null": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-jwt-exp-null": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-jwt-nbf-null": ("attestations[0]", "its issuer's DID document is not served"),
    "entity-card/attestation-key-multibase-no-header": ("attestations[0]", "the key it names is a publicKeyMultibase with no Multikey header"),
    "entity-card/attestation-key-jwk-null-first": ("attestations[0]", "the key it names states publicKeyJwk as null before its publicKeyMultibase"),
    "entity-card/attestation-key-first-member-read": ("attestations[0]", "the first key member of the method it names is another party's key"),
    "entity-card/attestation-jwt-key-multibase-no-header": ("attestations[0]", "the key its kid names is a publicKeyMultibase with no Multikey header"),
    "entity-card/attestation-jwt-duplicate-kid-last-read": ("attestations[0]", "its last kid is a key of another DID"),
    "entity-card/attestation-jwt-duplicate-issuer-last-read": ("attestations[0]", "its last issuer is another DID, whose key its kid does not name"),
    "entity-card/attestation-status-list-signer-key-small-order": ("statusLists[https://attestations.example/credentials/status/1]", "the list is signed under a key of small order"),
    "entity-card/attestation-status-list-signer-multibase-no-header": ("statusLists[https://attestations.example/credentials/status/1]", "the list's key is a publicKeyMultibase with no Multikey header"),
    "entity-card/attestation-key-x-spare-bit": ("attestations[0]", "the x of the key it names is spelled with a bit set past its last byte"),
    "entity-card/attestation-jwt-key-x-spare-bit": ("attestations[0]", "the x of the key its kid names is spelled with a bit set past its last byte"),
    "entity-card/attestation-key-x-padded": ("attestations[0]", "the x of the key it names is spelled with = padding"),
    "entity-card/attestation-jwt-key-x-padded": ("attestations[0]", "the x of the key its kid names is spelled with = padding"),
    "entity-card/attestation-key-x-standard-alphabet": ("attestations[0]", "the x of the key it names is spelled with the standard alphabet"),
    "entity-card/attestation-jwt-key-x-standard-alphabet": ("attestations[0]", "the x of the key its kid names is spelled with the standard alphabet"),
    "entity-card/attestation-key-x-space": ("attestations[0]", "the x of the key it names is spelled with a space inside it"),
    "entity-card/attestation-jwt-key-x-space": ("attestations[0]", "the x of the key its kid names is spelled with a space inside it"),
    "entity-card/attestation-status-list-signer-x-spare-bit": ("statusLists[https://attestations.example/credentials/status/1]", "the x of the list's key is spelled with a bit set past its last byte"),
    "entity-card/attestation-status-list-signer-x-padded": ("statusLists[https://attestations.example/credentials/status/1]", "the x of the list's key is spelled with = padding"),
    "entity-card/attestation-status-list-signer-x-standard-alphabet": ("statusLists[https://attestations.example/credentials/status/1]", "the x of the list's key is spelled with the standard alphabet"),
    "entity-card/attestation-status-list-signer-x-space": ("statusLists[https://attestations.example/credentials/status/1]", "the x of the list's key is spelled with a space inside it"),
    "entity-card/attestation-issuer-document-methods-not-a-list": ("attestations[0]", "its issuer's verificationMethod is no list, so the document lists no key there"),
    "entity-card/attestation-jwt-no-kid-issuer-document-assertion-method-string": ("attestations[0]", "its issuer's assertionMethod is a string, so the document lists no first key there"),
    "entity-card/attestation-jwt-no-kid-issuer-document-assertion-method-empty": ("attestations[0]", "its issuer's assertionMethod is empty, so the document lists no first key there"),
    "entity-card/attestation-issuer-document-assertion-method-one-object": ("attestations[0]", "its issuer's document lists no verificationMethod, the key embedded under assertionMethod alone as one object"),
    "entity-card/attestation-key-embedded-no-type": ("attestations[0]", "its issuer's document lists no verificationMethod, the key embedded under assertionMethod alone"),
    "entity-card/attestation-key-other-relationship-embeds": ("attestations[0]", "its issuer's document lists no verificationMethod, the key embedded under authentication alone"),
    "entity-card/attestation-status-list-jwt-no-break-space": ("statusLists[https://kyb.example/credentials/status/7]", "it is served after a NO-BREAK SPACE, so as served it is no compact JWT"),
}


def _base58btc_bytes(text: str):
    value = 0
    for character in text:
        index = _BASE58BTC.find(character)
        if index < 0:
            return None
        value = value * 58 + index
    body = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
    return b"\0" * (len(text) - len(text.lstrip("1"))) + body


def _ed25519_jwk_key(jwk):
    if not isinstance(jwk, dict) or jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
        return None
    try:
        key = strict_base64url_bytes(jwk["x"])
    except ValueError:
        return None
    # 4.1.2 rule 5(l): the one spelling of its bytes, so no set bits past the last byte.
    if base64.urlsafe_b64encode(key).rstrip(b"=").decode("ascii") != jwk["x"]:
        return None
    return key if len(key) == 32 else None


def _did_key(did: str):
    """The Ed25519 key a did:key DID is: `z` and the base58btc of 0xed01 and the key."""
    multikey = did[len("did:key:"):]
    raw = _base58btc_bytes(multikey[1:]) if multikey.startswith("z") else None
    return raw[2:] if raw is not None and len(raw) == 34 and raw[:2] == b"\xed\x01" else None


def _method_key(method: str, issuer: str, did_documents: dict):
    """The Ed25519 key `method`, a DID URL of `issuer` or a fragment of one, names, or None."""
    if not isinstance(method, str) or not isinstance(issuer, str):
        return None
    did, _, fragment = method.partition("#")
    did = did or issuer
    if did != issuer:
        return None
    if did.startswith("did:key:"):
        return _did_key(did)
    document = did_documents.get(did)
    if not isinstance(document, dict):
        return None
    for entry in document.get("verificationMethod", []):
        if isinstance(entry, dict) and entry.get("id") in (f"{did}#{fragment}", f"#{fragment}"):
            return _stated_key(entry)
    return None


def _stated_key(method: dict):
    """The Ed25519 key the first of `publicKeyJwk`, `publicKeyMultibase` and `publicKeyBase58`,
    in that order, `method` states gives, a member stated as null included, or None: a JWK; a Multikey, `z` and the
    base58btc of 0xed01 and the key (W3C Controlled Identifiers v1.0 2.2.2); or the key alone in
    base58btc."""
    member = next((name for name in ("publicKeyJwk", "publicKeyMultibase", "publicKeyBase58") if name in method), None)
    value = method.get(member) if member else None
    if member == "publicKeyJwk":
        return _ed25519_jwk_key(value)
    if not isinstance(value, str):
        return None
    if member == "publicKeyMultibase":
        raw = _base58btc_bytes(value[1:]) if value.startswith("z") else None
        return raw[2:] if raw is not None and len(raw) == 34 and raw[:2] == b"\xed\x01" else None
    raw = _base58btc_bytes(value)
    return raw if raw is not None and len(raw) == 32 else None


def _first_assertion_key(issuer, did_documents: dict):
    if not isinstance(issuer, str):
        return None
    if issuer.startswith("did:key:"):
        return _did_key(issuer)
    document = did_documents.get(issuer)
    methods = document.get("assertionMethod", []) if isinstance(document, dict) else []
    first = methods[0] if methods else None
    return _method_key(first, issuer, did_documents) if isinstance(first, str) else None


# The vectors whose credential, made not to verify, carries a signature that meets the verification
# equation all the same, by where it is carried: only the refusal of a key of small order refuses it.
EQUATION_HOLDS = {
    "entity-card/attestation-key-small-order": "attestations[0]",
    "entity-card/attestation-jwt-key-small-order": "attestations[0]",
    "entity-card/attestation-status-list-signer-key-small-order": "statusLists[https://attestations.example/credentials/status/1]",
}


def object_verifies(credential: dict, did_documents: dict, check=ed25519_verify) -> bool:
    """Whether the eddsa-jcs-2022 proofs of `credential`, an object, verify, its signature checked
    by `check`: by default ed25519_verify, which refuses a key of small order. As SPEC-ENTITY-CARD
    4.1.2 rule 5(a) reads them: each `DataIntegrityProof` of that cryptosuite its `proof` states,
    as one object or in a proof set, an array of objects, of which there is at least one and each
    verifies over the credential without its `proof`; a proof of another suite is not read."""
    proof = credential.get("proof")
    stated = proof if isinstance(proof, list) else [proof]
    if not all(isinstance(member, dict) for member in stated):
        return False
    read = [member for member in stated
            if member.get("type") == "DataIntegrityProof" and member.get("cryptosuite") == "eddsa-jcs-2022"]
    return bool(read) and all(_proof_verifies(credential, member, did_documents, check) for member in read)


def _proof_verifies(credential: dict, proof: dict, did_documents: dict, check) -> bool:
    """Whether one eddsa-jcs-2022 `proof` of `credential` verifies over it without its `proof`."""
    value = proof.get("proofValue")
    signature = _base58btc_bytes(value[1:]) if isinstance(value, str) and value.startswith("z") else None
    if signature is None or len(signature) != 64:
        return False
    configuration = {name: member for name, member in proof.items() if name != "proofValue"}
    document = {name: member for name, member in credential.items() if name != "proof"}
    if "@context" in configuration:
        signed_context = configuration["@context"]
        stated = document.get("@context")
        if not isinstance(signed_context, list) or not isinstance(stated, list):
            return False
        # Compared as RFC 8785 writes each, since Python's `==` takes `true` for `1`.
        try:
            if jcs(stated[:len(signed_context)], unsafe_integers=True) != jcs(signed_context, unsafe_integers=True):
                return False
        except ValueError:
            # No RFC 8785 form, so no signature could have been made over it.
            return False
        document["@context"] = signed_context
    issuer = credential.get("issuer")
    issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
    key = _method_key(proof.get("verificationMethod"), issuer, did_documents)
    if key is None:
        return False
    try:
        data = (hashlib.sha256(jcs(configuration, unsafe_integers=True)).digest()
                + hashlib.sha256(jcs(document, unsafe_integers=True)).digest())
    except ValueError:
        # No RFC 8785 form, so no signature could have been made over it.
        return False
    return check(key, data, signature)


def jwt_verifies(token: str, did_documents: dict, check=ed25519_verify) -> bool:
    """Whether the signature of `token`, a credential as a compact JWT, verifies, checked by
    `check`: by default ed25519_verify, which refuses a key of small order."""
    parts = token.split(".")
    if len(parts) != 3:
        return False
    try:
        header = read_json(jws_segment_bytes(parts[0]).decode("utf-8"))
        payload = read_json(jws_segment_bytes(parts[1]).decode("utf-8"))
        signature = padded_base64url_bytes(parts[2])
    except ValueError:
        return False
    if not isinstance(header, dict) or not isinstance(payload, dict) or header.get("alg") not in ("EdDSA", "Ed25519"):
        return False
    # The credential's issuer: a VC Data Model 2.0 payload states it, and a 1.1 VC-JWT as its iss.
    issuer = payload.get("issuer", payload.get("iss"))
    issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
    kid = header.get("kid")
    key = _method_key(kid, issuer, did_documents) if kid is not None else _first_assertion_key(issuer, did_documents)
    return key is not None and check(key, (parts[0] + "." + parts[1]).encode("ascii"), signature)


def credentials_of(vector_input: dict):
    """Every credential `vector_input` carries, by where it is carried: its Card's attestations and
    capability credentials, and its status lists."""
    card = vector_input.get("card", {})
    if isinstance(card, str):
        # The Card's JSON text, of members that share a name the lexically last (SPEC.md 7.8).
        card = read_json(card)
    for index, attestation in enumerate(card.get("attestations", [])):
        yield f"attestations[{index}]", attestation.get("vc")
    for index, capability in enumerate(card.get("capabilities", [])):
        if isinstance(capability, dict):
            for inner, attestation in enumerate(capability.get("attestations", [])):
                yield f"capabilities[{index}].attestations[{inner}]", attestation.get("vc")
    for url, served in (vector_input.get("statusLists") or {}).items():
        yield f"statusLists[{url}]", _served_credential(served)


def _served_credential(served):
    """The credential a list served as text carries: the compact JWT the text is, once the JSON
    whitespace around it is removed, or the JSON string it is (SPEC-ENTITY-CARD 4.1.2 rule 7(d)).
    A list given as any other value is the credential itself."""
    if not isinstance(served, str):
        return served
    text = served.strip(" \t\n\r")
    if not text.startswith('"'):
        return text
    try:
        value = read_json(text)
    except ValueError:
        return text
    return value if isinstance(value, str) else text


def verifies(credential, did_documents: dict) -> bool:
    if isinstance(credential, str):
        return jwt_verifies(credential, did_documents)
    return isinstance(credential, dict) and object_verifies(credential, did_documents)


def mismatches(vector_file: dict) -> list:
    """Each credential of the file whose signature verifies where it is not made to, or does not
    where it is, as `vector id at where: verifies` or `... does not verify`; and each vector named
    in MADE_NOT_TO_VERIFY that is not in the file. A credential named in EQUATION_HOLDS must also meet
    the verification equation, as `... does not meet the verification equation`."""
    found = []
    ids = set()
    for vector in vector_file["vectors"]:
        ids.add(vector["id"])
        documents = vector["input"].get("didDocuments") or {}
        made_not_to = MADE_NOT_TO_VERIFY.get(vector["id"], (None, None))[0]
        for where, credential in credentials_of(vector["input"]):
            if verifies(credential, documents) == (where == made_not_to):
                found.append(f"{vector['id']} at {where}: {'verifies' if where == made_not_to else 'does not verify'}")
            if EQUATION_HOLDS.get(vector["id"]) == where and not (
                    object_verifies(credential, documents, ed25519_equation_holds) if isinstance(credential, dict)
                    else isinstance(credential, str) and jwt_verifies(credential, documents, ed25519_equation_holds)):
                found.append(f"{vector['id']} at {where}: does not meet the verification equation")
    found.extend(f"{name}: not in the file" for name in [*MADE_NOT_TO_VERIFY, *EQUATION_HOLDS] if name not in ids)
    return found
