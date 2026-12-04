"""SPEC.md 7.8: the digest of a request proof, which a response proof signs as
`requestProofDigest` to name the one call it answers.

A request proof is of the session form, `{jws, meta}` (7.4, 11.8), or of the Entity Card form,
`org.kya-os/proof.v1` (SPEC-ENTITY-CARD.md 8). Its signed form is the JSON object
`{"signingInput": "<header>.<payload>", "signature": S}`: the header segment of its JWS as
received, the payload a verifier rebuilds from its claims, written as base64url without padding,
and the signature's bytes, written so too. Every segment is read as 7.4 reads a proof's. The
digest is the SHA-256 of the domain `org.kya-os.request-proof.v1`, a zero byte and the RFC 8785
form of the signed form.
"""

import re

from base64url import b64url_nopad, strict_base64url_bytes
from card_proof import covered_claims
from digests import domain_digest
from response_proof import proof_of_its_form, signed_payload
from strict_json import jcs

REQUEST_PROOF_DOMAIN = b"org.kya-os.request-proof.v1\x00"

_CARD_PROFILES = ("org.kya-os/proof.v1", "org.kya-os/proof@1")
_CARD_MEMBERS = {"prf", "alg", "did", "kid", "audience", "nonce", "created", "expires", "requestHash", "cnf",
                 "jws", "httpSig"}
_CARD_KID = re.compile(r"did:(key|web):.+#.+", re.DOTALL)


def _card_proof_of_its_form(proof: dict) -> bool:
    """`proof` is an `org.kya-os/proof.v1` of the form SPEC-ENTITY-CARD.md 8.2 gives one: its
    members and no other, of their types (the reference's schema reads a DID and a nonce more
    closely still)."""
    if not set(proof) <= _CARD_MEMBERS:
        return False
    strings = ("did", "audience", "nonce", "requestHash", "jws")
    if not all(isinstance(proof.get(name), str) and proof[name] for name in strings):
        return False
    times = [proof.get(name) for name in ("created", "expires")]
    if not all(isinstance(time, int) and not isinstance(time, bool) and time >= 0 for time in times):
        return False
    kid = proof.get("kid")
    if not isinstance(kid, str) or not _CARD_KID.fullmatch(kid):
        return False
    cnf = proof.get("cnf")
    if "cnf" in proof and not (isinstance(cnf, dict) and set(cnf) == {"jkt"} and isinstance(cnf["jkt"], str)):
        return False
    if "httpSig" in proof and not (isinstance(proof["httpSig"], str) and proof["httpSig"]):
        return False
    return proof.get("prf") in _CARD_PROFILES and proof.get("alg") in ("EdDSA", "ES256")


def request_proof_signed_form(proof) -> dict:
    """The signed form of `proof` (7.8). Raises ValueError for a value that has none: one of
    neither form, or not of its form, or whose JWS is not three segments that read as 7.4 reads
    them, with a header and a signature, and, for the Entity Card form, no payload segment."""
    if not isinstance(proof, dict):
        raise ValueError("a request proof is an object")
    if isinstance(proof.get("meta"), dict):
        if not proof_of_its_form(proof):
            raise ValueError("a session request proof is of its form")
        payload, detached = signed_payload(proof["meta"]), False
    else:
        if not _card_proof_of_its_form(proof):
            raise ValueError("an Entity Card request proof is of its form")
        payload, detached = jcs(covered_claims(proof)), True
    segments = proof["jws"].split(".")
    if len(segments) != 3:
        raise ValueError("a request proof's JWS is three segments")
    header, carried, signature = segments
    signature_bytes = [strict_base64url_bytes(segment) for segment in segments][2]
    if not header:
        raise ValueError("a request proof's JWS has a protected header")
    if detached and carried:
        raise ValueError("an Entity Card request proof's JWS is detached")
    if not signature or not signature_bytes:
        raise ValueError("a request proof's signature is at least one byte")
    return {"signingInput": header + "." + b64url_nopad(payload), "signature": b64url_nopad(signature_bytes)}


def request_proof_digest(proof) -> str:
    """The `requestProofDigest` that names `proof` (7.8). Raises ValueError for one with no
    signed form, which no response proof names."""
    return domain_digest(REQUEST_PROOF_DOMAIN, request_proof_signed_form(proof))
