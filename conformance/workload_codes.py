#!/usr/bin/env python3
"""A second implementation of the rules of the workload identity profile, written from the
specification text and checked against the vectors, that derives the verdict, the report and the
codes of every `agent-deployment` vector and of every `workload-identity` vector whose credential is
a JWT-SVID or a WIT with its WPT, and compares them with the vector's `expected` and
`expectedReport`. It shows that a second reading of the text gives the vectors' reports; it does not
show that the text admits no other.

It reads SPEC-WORKLOAD.md (the Conformance section, 3.1, 3.2, 3.4, 3.5, 3.6, 4.1, 4.2, 5.2, 6.1,
6.2, 6.3 and Appendix A), the sections of SPEC-ENTITY-CARD.md that 6.1 rule 3 cites (4.1.2 rule
5(l) and Appendix D.6, as attestation_codes.py reads them), and the documents they cite
(VC Data Integrity and eddsa-jcs-2022, RFC 3339, RFC 7515, RFC 7518 3.3, RFC 7638, RFC 8017 8.2,
RFC 8785, SPIFFE-ID, JWT-SVID, WIT-SVID and WIMSE-WPT). It shares no code with the TypeScript
reference: RFC 8785 comes from strict_json.py, Ed25519 from ed25519.py, the reading of a DID
document and of an issuer's key from attestation_codes.py, and RSASSA-PKCS1-v1_5 is computed here
with `pow`.

It does not read an X.509-SVID: the standard library parses no certificate, so the `x509-svid/`
vectors are checked by the TypeScript reference alone, and counted here as not read.

Where the specification leaves a choice to the verifier, the choice is a named constant or
function below, marked CHOICE, with the section that leaves it. Each place the text settles is
marked with the section that settles it.

It reads the text twice. Every rule a vector breaks gives the codes the normative suite allows,
which each vector of the normative suite is held to by default: a code the vector lists must be one
the rules allow, and every code they allow must be listed. Each vector is held to them under a clock
tolerance of 0 and of 600 seconds, the most 3.2 rule 6 and 6.1 rule 4 allow, and must decide alike
under both. The order REFERENCE-IMPLEMENTATION.md gives gives the one code the reference reports,
which `--reference` holds each vector of the reference suite (conformance/reference/) to, with the
DID documents it asks for. By default it also checks that each vector the reference suite holds
whole turns on a choice the text leaves the verifier, so that the normative suite could not hold
it.

    python3 conformance/workload_codes.py [--reference] [--verbose]

prints one line per mismatch, `<vector id>: <field> expected X, computed Y`, then `RESULT: PASS` or
`RESULT: FAIL (<n> mismatches)`, and exits non-zero on any mismatch.
"""

import argparse
import hashlib
import math
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
# The modules beside this script are imported from its directory, as verify.py imports them, and a
# run leaves no bytecode cache there.
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True

from attestation_codes import (Refusal, Verifier, assertion_method_key, b64url, base58btc,  # noqa: E402
                               eddsa_jcs_2022_verifies, rfc3339_ms, strict_base64url, with_reference)
from attestation_codes import _verification_method_of_issuer as names_a_key_of  # noqa: E402
from ed25519 import ed25519_verify  # noqa: E402
from strict_json import jcs, read_json  # noqa: E402

# The Conformance section: "The transient codes are `did_unavailable`, `bundle_unavailable`,
# `status_unavailable`, `deadline_exceeded` and `runtime_error` ... No other code is transient."
TRANSIENT = frozenset(("did_unavailable", "bundle_unavailable", "status_unavailable", "deadline_exceeded", "runtime_error"))

# 3.2 rule 6 and 6.1 rule 4: "a tolerance ... of no more than 600 seconds".
MOST_TOLERANCE_SECONDS = 600
# The tolerances each vector of the normative suite must decide alike under.
TOLERANCES = (0, MOST_TOLERANCE_SECONDS)
# REFERENCE-IMPLEMENTATION.md: the reference holds every bound with at most 300 seconds
# (`MAX_CLOCK_TOLERANCE_SEC`), as its adapter does.
REFERENCE_TOLERANCE_SECONDS = 300


# ---------------------------------------------------------------------------------------------
# What every form reads: a SPIFFE ID (3.2 rule 2).
# ---------------------------------------------------------------------------------------------

# 3.2 rule 2: "the scheme `spiffe`, a trust domain name, and a path of one segment or more, written
# as [SPIFFE-ID] 2.1 to 2.3 require, with the trust domain name in lower case, nothing
# percent-encoded, no empty, `.` or `..` segment, no trailing `/`, and no query or fragment".
# SPIFFE-ID 2.1: a trust domain name is lower-case letters, digits, `.`, `-` and `_`; 2.2: a path
# segment is letters, digits, `.`, `-` and `_`.
_WORKLOAD_SPIFFE_ID = re.compile(r"spiffe://([a-z0-9._-]+)((?:/[A-Za-z0-9._-]+)+)")
# 4.1: "A SPIFFE ID is that of a workload as 3.2 rule 2 reads one, of at most 2,048 characters";
# SPIFFE-ID 2.3 sets the same bound.
MAX_SPIFFE_ID_LENGTH = 2048


def is_workload_spiffe_id(value):
    """3.2 rule 2: a SPIFFE ID this profile reads, which names a workload."""
    if not isinstance(value, str) or len(value) > MAX_SPIFFE_ID_LENGTH:
        return False
    match = _WORKLOAD_SPIFFE_ID.fullmatch(value)
    return match is not None and not any(segment in (".", "..") for segment in match.group(2).split("/")[1:])


# The authority of any URI written with `//`, as written.
_AUTHORITY = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*)")


def trust_domain_named(value):
    """The trust domain an identifier names, as written, or None (3.2 rule 3: "the trust bundle of
    the trust domain its SPIFFE ID names"; 5.2: "The trust domain of a credential is the trust
    domain of its `credentialSubject.workload.spiffeId`"). CHOICE: a verifier that reads an
    identifier it then refuses as misspelt reads its trust domain as its authority, as written,
    since 3.2 rule 2 forbids rewriting it and compares as strings: so `spiffe://PROD.example/...`
    names a trust domain no bundle is kept for, and `wimse://prod.example/...` the trust domain
    `prod.example`, whose authorities then vouch for its signature. Either way it is refused for
    its spelling; the first may also be refused as no authority vouching (3.2 rule 4)."""
    if not isinstance(value, str):
        return None
    match = _AUTHORITY.match(value)
    return match.group(1) if match and match.group(1) else None


def _within(now_ms, start_s=None, end_s=None, tolerance_s=0):
    """3.2 rule 6: the code of a clock that reads a credential outside the validity it states, a
    bound held with `tolerance_s`, or None. The bounds are seconds, `now_ms` milliseconds; both
    held exactly."""
    if end_s is not None and now_ms > (end_s + tolerance_s) * 1000:
        return "workload_expired"
    if start_s is not None and now_ms < (start_s - tolerance_s) * 1000:
        return "workload_not_yet_valid"
    return None


def is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


# ---------------------------------------------------------------------------------------------
# JSON Web Signatures and the keys of a bundle.
# ---------------------------------------------------------------------------------------------

class Jws:
    """A compact JWS (RFC 7515 7.1): its header and payload, each a JSON object, its signature and
    the input it signs."""

    def __init__(self, header, payload, signature, signing_input):
        self.header = header
        self.payload = payload
        self.signature = signature
        self.signing_input = signing_input


def read_jws(token):
    """A compact JWS, three base64url segments whose first two are JSON objects, or None (3.4: "one
    that is not a compact JWS ... as `workload_malformed`")."""
    if not isinstance(token, str):
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header, payload, signature = (strict_base64url(part) for part in parts)
    if header is None or payload is None or signature is None:
        return None
    try:
        header, payload = read_json(header.decode("utf-8")), read_json(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return Jws(header, payload, signature, (parts[0] + "." + parts[1]).encode("ascii"))


# 3.2 rule 8: "whose `alg` is not one its specification lists ([JWT-SVID] 2.1, [WIT-SVID] 2.3)":
# the RSA, ECDSA and RSASSA-PSS algorithms of RFC 7518 3.3 to 3.5, and ML-DSA. EdDSA is not listed.
SVID_ALGORITHMS = ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512",
                   "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")

# RFC 8017 9.2 note 1: the DER of each DigestInfo, before the hash.
_DIGEST_INFO = {
    "RS256": (hashlib.sha256, bytes.fromhex("3031300d060960864801650304020105000420")),
    "RS384": (hashlib.sha384, bytes.fromhex("3041300d060960864801650304020205000430")),
    "RS512": (hashlib.sha512, bytes.fromhex("3051300d060960864801650304020305000440")),
}


class CannotCheck(Exception):
    """A signature by an algorithm this checker does not compute; no vector holds one."""


def _rsa_key(jwk):
    """RFC 7518 6.3.1: an RSA public key's modulus and exponent, base64url of big-endian integers of
    one byte or more, or None for a key that does not import."""
    n, e = strict_base64url(jwk.get("n")), strict_base64url(jwk.get("e"))
    if not n or not e or n[0] == 0:
        return None
    return int.from_bytes(n, "big"), int.from_bytes(e, "big"), len(n)


def _ed25519_key(jwk):
    """RFC 8037 2: an Ed25519 public key's 32 bytes, its `x`, or None."""
    if jwk.get("crv") != "Ed25519":
        return None
    x = strict_base64url(jwk.get("x"))
    return x if x is not None and len(x) == 32 else None


def key_imports(jwk):
    """3.2 rule 5: whether an authority is a key that imports, which "can verify" a signature."""
    if not isinstance(jwk, dict):
        return False
    if jwk.get("kty") == "RSA":
        return _rsa_key(jwk) is not None
    if jwk.get("kty") == "OKP":
        return _ed25519_key(jwk) is not None
    return False


def rsassa_pkcs1_v1_5_verifies(key, alg, message, signature):
    """RFC 8017 8.2.2, RSASSA-PKCS1-v1_5 verification, with EMSA-PKCS1-v1_5 (9.2) of the hash
    `alg` names."""
    modulus, exponent, length = key
    if len(signature) != length:
        return False
    s = int.from_bytes(signature, "big")
    if s >= modulus:
        return False
    hash_of, prefix = _DIGEST_INFO[alg]
    t = prefix + hash_of(message).digest()
    if length < len(t) + 11:
        return False
    return pow(s, exponent, modulus).to_bytes(length, "big") == b"\x00\x01" + b"\xff" * (length - len(t) - 3) + b"\x00" + t


def signed_by(jwk, alg, jws):
    """Whether `jws`'s signature verifies under the JWK `jwk` by the algorithm `alg`."""
    if not isinstance(jwk, dict):
        return False
    if alg in _DIGEST_INFO:
        key = _rsa_key(jwk) if jwk.get("kty") == "RSA" else None
        return key is not None and rsassa_pkcs1_v1_5_verifies(key, alg, jws.signing_input, jws.signature)
    if alg == "EdDSA":
        key = _ed25519_key(jwk) if jwk.get("kty") == "OKP" else None
        return key is not None and ed25519_verify(key, jws.signing_input, jws.signature)
    raise CannotCheck(alg)


def token_hash(token):
    """WIMSE-WPT 3.1: the base64url of the SHA-256 of a token's ASCII, as `wth`, `tth` and `oth`
    state one."""
    return b64url(hashlib.sha256(token.encode("ascii")).digest())


def jwk_thumbprint(jwk):
    """RFC 7638 3: the SHA-256 of the key's required members, RFC 8785 ordered, in base64url (3.1:
    the `jkt` confirmation)."""
    required = {"RSA": ("e", "kty", "n"), "OKP": ("crv", "kty", "x"), "EC": ("crv", "kty", "x", "y")}[jwk["kty"]]
    return b64url(hashlib.sha256(jcs({name: jwk[name] for name in required})).digest())


# ---------------------------------------------------------------------------------------------
# Findings: each rule broken, with its code and the place the reference checks it.
# ---------------------------------------------------------------------------------------------

class Findings:
    """The rules a presentation or a credential breaks, each as (place, code): its code, and where
    REFERENCE-IMPLEMENTATION.md's order checks it, so the first place is the reference's code."""

    def __init__(self):
        self.found = []

    def add(self, place, code):
        self.found.append((place, code))

    def codes(self):
        return sorted({code for _, code in self.found})

    def first(self):
        return min(self.found)[1] if self.found else None

    def first_place(self):
        return min(self.found)[0] if self.found else None


class Reading:
    """How a run reads the text: the clock tolerance, and each choice the text leaves a verifier.
    `reference` reads it as REFERENCE-IMPLEMENTATION.md says the reference does: it stops at the
    first check that refuses, holds the lifetimes of its defaults, and records a WPT's `jti` only
    once every other check held."""

    def __init__(self, tolerance_s, reference=False, lifetimes=None, records_early=False):
        self.tolerance_s = tolerance_s
        self.reference = reference
        # 3.2 rule 7: "A relying party MAY refuse a credential valid for longer than it accepts".
        # CHOICE: None accepts any lifetime; the reference's defaults are REFERENCE_LIFETIMES.
        self.lifetimes = lifetimes
        # 3.5 rule 4: "It SHOULD record a `jti` only once every other check of the presentation
        # has held". CHOICE: `records_early` records it once the WPT's signature verified.
        self.records_early = records_early


# REFERENCE-IMPLEMENTATION.md, "Limits and defaults": the longest lifetime the reference accepts,
# in seconds, of a JWT-SVID (from its `iat`, or now), a WIT (from its `nbf`, or now) and a WPT
# (from now).
REFERENCE_LIFETIMES = {"jwt-svid": 3600, "wit": 86_400, "wpt": 300}


def _outlives(reading, form, expires_s, starts_s, now_ms):
    if reading.lifetimes is None or not is_number(expires_s):
        return False
    start_ms = starts_s * 1000 if is_number(starts_s) else now_ms
    return expires_s * 1000 - start_ms > reading.lifetimes[form] * 1000


# ---------------------------------------------------------------------------------------------
# The workload: 3.2, 3.4 and 3.5.
# ---------------------------------------------------------------------------------------------

FORM_MEMBERS = ("x509Svid", "svid", "wit")


class Record:
    """The record of the WPT `jti`s accepted (3.5 rule 4), one for each vector, with how it
    answers: None when it answers, or the code it fails with."""

    def __init__(self, vector_input):
        self.seen = set()
        self.fails = {"fails": "runtime_error", "unanswered": "deadline_exceeded"}.get(vector_input.get("replayRecord"))


def authorities_of(vector_input, trust_domain, use, kid, found, place):
    """3.2 rules 3 to 5: the authorities of the form's kind, `use`, in the bundle of the trust
    domain, those with the `kid` named where one is; None, the code added to `found`, where none
    can vouch."""
    if trust_domain in (vector_input.get("unreadableBundles") or []):
        found.add(place, "bundle_unavailable")
        return None
    if trust_domain in (vector_input.get("unansweredBundles") or []):
        found.add(place, "deadline_exceeded")
        return None
    bundle = (vector_input.get("bundles") or {}).get(trust_domain)
    authorities = [jwk for jwk in bundle or [] if isinstance(jwk, dict) and jwk.get("use") == use
                   and (kid is None or jwk.get("kid") == kid)]
    if not authorities:
        found.add(place, "key_not_authorized")
        return None
    return authorities


def vouched(authorities, alg, jws, names_kid):
    """3.2 rules 4 and 5: None where an authority's signature holds, else the code: for a token
    that names no `kid`, `bundle_unavailable` where an authority tried can verify no signature."""
    if any(signed_by(jwk, alg, jws) for jwk in authorities):
        return None
    if not names_kid and not all(key_imports(jwk) for jwk in authorities):
        return "bundle_unavailable"
    return "key_not_authorized"


def jwt_svid_findings(vector_input, token, reading, found):
    """3.4 and 3.2 for a JWT-SVID, at the places the reference checks them (REFERENCE-
    IMPLEMENTATION.md, "Order of the checks": its form, the authorities of its trust domain, the
    clock, then the signature and the claims). The identity it states, or None."""
    jws = read_jws(token)
    if jws is None:                                                       # 3.4
        found.add(1, "workload_malformed")
        return None
    header, claims = jws.header, jws.payload
    alg = header.get("alg")
    if alg not in SVID_ALGORITHMS:                                        # 3.2 rule 8
        found.add(2, "invalid_proof")
    # JWT-SVID 2.3: a `typ`, where stated, is `JWT` or `JOSE`; 2.2: a `kid`, where stated, a string.
    if "typ" in header and header["typ"] not in ("JWT", "JOSE"):
        found.add(3, "workload_malformed")
    kid = header.get("kid")
    if "kid" in header and not isinstance(kid, str):
        found.add(4, "workload_malformed")
    subject = claims.get("sub")
    if not is_workload_spiffe_id(subject):                                # 3.2 rule 2
        found.add(5, "workload_malformed")
    audience = claims.get("aud")
    audiences = [audience] if isinstance(audience, str) else audience
    if not (isinstance(audiences, list) and audiences and all(isinstance(a, str) for a in audiences)):
        found.add(6, "workload_malformed")                               # 3.4: JWT-SVID 3 requires `aud`
        audiences = []
    authorities = None
    trust_domain = trust_domain_named(subject)
    if trust_domain is not None:
        authorities = authorities_of(vector_input, trust_domain, "jwt-svid", kid if isinstance(kid, str) else None, found, 7)
    now_ms = None if vector_input.get("clockFails") else vector_input["nowMs"]
    if now_ms is None:                                                    # 3.2 rule 6
        found.add(8, "runtime_error")
    if authorities is not None:                                           # 3.2 rules 4 and 5
        code = vouched(authorities, alg, jws, isinstance(kid, str))
        if code is not None:
            found.add(9, code)
    expires = claims.get("exp")
    if not is_number(expires):                                            # 3.4: JWT-SVID 3 requires `exp`
        found.add(10, "workload_malformed")
    if vector_input["audience"] not in audiences:                         # 3.4: JWT-SVID 3.2
        # An SVID that states no `aud` names no audience that is the relying party either.
        found.add(11, "audience_mismatch")
    if now_ms is not None:
        nbf = claims.get("nbf")
        if is_number(nbf) and _within(now_ms, start_s=nbf, tolerance_s=reading.tolerance_s):
            found.add(12, "workload_not_yet_valid")                      # 3.2 rule 6
        if is_number(expires) and _within(now_ms, end_s=expires, tolerance_s=reading.tolerance_s):
            found.add(13, "workload_expired")
        issued = claims.get("iat")
        if is_number(issued) and _within(now_ms, start_s=issued, tolerance_s=reading.tolerance_s):
            found.add(14, "workload_not_yet_valid")                      # 3.2 rule 6: an `iat` ahead
        if _outlives(reading, "jwt-svid", expires, issued, now_ms):
            found.add(15, "workload_malformed")                          # 3.2 rule 7
    if not is_number(expires) or not isinstance(subject, str):
        return None
    return {"spiffeId": subject, "expiresAt": expires * 1000, "form": "jwt-svid"}


# 3.5 rule 3: "A request whose path holds a `.` or `..` segment", written out or percent-encoded.
_DOT_SEGMENT = re.compile(r"(?:\.|%2[eE]){1,2}")


def _request_readable(request):
    """3.5 rule 3: a request whose path a WPT can be checked against: a method, and a path of the
    request target with no `.` or `..` segment."""
    if not isinstance(request, dict) or not isinstance(request.get("method"), str):
        return False
    path = request.get("path")
    if not isinstance(path, str) or not path.startswith("/"):
        return False
    return not any(_DOT_SEGMENT.fullmatch(segment) for segment in path.split("?", 1)[0].split("/"))


# 3.5 rule 3: a target URI split as it is written, into its scheme, its authority and its path.
_TARGET_URI = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<authority>[^/?#]*)(?P<path>/[^?#]*)?")
# An authority's host, a bracketed IP literal or a name, and its port, which may be empty.
_TARGET_AUTHORITY = re.compile(r"(?P<host>\[[^\]]*\]|[^:\[\]]+)(?::(?P<port>[0-9]*))?")
# RFC 3986 6.2.3: the port a scheme names when its authority states none.
_DEFAULT_PORTS = {"https": 443, "http": 80}


def _target_of(value):
    """3.5 rule 3: a target URI read as its origin and its path. The origin is its scheme and host
    in lower case, with a port only where it states one that is not its scheme's default, as the URL
    Standard serialises the origin of a URL it parses; the path is as written, `/` where it states
    none ("a target URI with no path names `/`"). None for a value that names no target URI: one
    with userinfo, a query or a fragment, or a C0 control, a space, DEL or a backslash. A host with
    a percent sign or a character outside ASCII, which the URL Standard decodes or maps first, is
    one no vector holds, and is read as naming none."""
    if not isinstance(value, str) or any(ord(char) <= 0x20 or char in "\x7f\\" for char in value):
        return None
    target = _TARGET_URI.fullmatch(value)
    if target is None or "@" in target["authority"]:
        return None
    authority = _TARGET_AUTHORITY.fullmatch(target["authority"])
    if authority is None or "%" in authority["host"] or not authority["host"].isascii():
        return None
    scheme, host, port = target["scheme"].lower(), authority["host"].lower(), authority["port"]
    port = int(port) if port else None
    if port is not None and port > 65535:
        return None
    origin = f"{scheme}://{host}" + ("" if port is None or port == _DEFAULT_PORTS.get(scheme) else f":{port}")
    return origin, target["path"] or "/"


def _names_target(audience, settings, request_path):
    """3.5 rule 3: whether `aud` names a target URI of the relying party, its origin one of the
    configured origins, compared as origins, and its path the request's as the request wrote it,
    character for character; or an alias, a configured URI matched whole."""
    if audience in (settings.get("aliases") or []):
        return True
    read = _target_of(audience)
    origins = {named[0] for named in map(_target_of, settings.get("targets") or []) if named is not None}
    return read is not None and read[0] in origins and read[1] == re.split(r"[?#]", request_path, maxsplit=1)[0]


def wit_findings(vector_input, presented, reading, found, record):
    """3.5 and 3.2 for a WIT with its WPT, at the places the reference checks them (REFERENCE-
    IMPLEMENTATION.md: "the WIT whole, then the WPT's form, its `alg`, its signature and its
    window, its lifetime, its audience, its `wth`, `tth`, `oth` and `htm`, and last whether its
    `jti` was accepted before"). The identity it states, or None."""
    token = presented["wit"]
    proof = presented.get("proof")
    if proof is None:                                                     # 3.5 rule 1
        found.add(1, "workload_malformed")
    settings = vector_input.get("workloadProofs")
    if settings is None:
        # 3.5 rule 1: "A relying party that is not set up to accept WITs refuses one as
        # `configuration_error`". CHOICE: such a verifier reads nothing of the WIT.
        found.add(2, "configuration_error")
        return None
    jws = read_jws(token)
    if jws is None:
        found.add(3, "workload_malformed")
        return None
    header, claims = jws.header, jws.payload
    if header.get("typ") != "wit+jwt":                                   # WIT-SVID 2: `typ` is `wit+jwt`
        found.add(4, "workload_malformed")
    alg = header.get("alg")
    if alg not in SVID_ALGORITHMS:                                        # 3.2 rule 8
        found.add(5, "invalid_proof")
    kid = header.get("kid")
    if not isinstance(kid, str) or "aud" in claims:                      # WIT-SVID 2.2, 3: a `kid`, no `aud`
        found.add(6, "workload_malformed")
    subject = claims.get("sub")
    if not is_workload_spiffe_id(subject):                                # 3.2 rule 2
        found.add(7, "workload_malformed")
    confirmed = (claims.get("cnf") or {}).get("jwk") if isinstance(claims.get("cnf"), dict) else None
    if not isinstance(confirmed, dict) or not isinstance(confirmed.get("alg"), str) or not key_imports(confirmed):
        found.add(8, "workload_malformed")                               # WIT-SVID 3: `cnf.jwk`, with its `alg`
        confirmed = None
    authorities = None
    trust_domain = trust_domain_named(subject)
    if trust_domain is not None:
        authorities = authorities_of(vector_input, trust_domain, "wit-svid", kid if isinstance(kid, str) else None, found, 9)
    now_ms = None if vector_input.get("clockFails") else vector_input["nowMs"]
    if now_ms is None:
        found.add(10, "runtime_error")
    if authorities is not None:
        code = vouched(authorities, alg, jws, isinstance(kid, str))
        if code is not None:
            found.add(11, code)
    expires = claims.get("exp")
    if not is_number(expires):                                            # WIT-SVID 3: `exp` is required
        found.add(12, "workload_malformed")
    if now_ms is not None:
        nbf = claims.get("nbf")
        # 3.2 rule 6: "That of a WIT runs from its `nbf`, where it states one, to its `exp`, and its
        # `iat` limits nothing".
        if is_number(nbf) and _within(now_ms, start_s=nbf, tolerance_s=reading.tolerance_s):
            found.add(13, "workload_not_yet_valid")
        if is_number(expires) and _within(now_ms, end_s=expires, tolerance_s=reading.tolerance_s):
            found.add(13, "workload_expired")
        if _outlives(reading, "wit", expires, nbf, now_ms):
            found.add(14, "workload_malformed")
    if proof is not None:
        wpt_findings(vector_input, presented, token, subject, confirmed, settings, now_ms, reading, found, record)
    if not is_number(expires) or not isinstance(subject, str) or confirmed is None:
        return None
    return {"spiffeId": subject, "expiresAt": expires * 1000, "form": "wit", "confirmation": {"jkt": jwk_thumbprint(confirmed)}}


def wpt_findings(vector_input, presented, wit_token, sender, confirmed, settings, now_ms, reading, found, record):
    """3.5 rules 2 to 5 for the WPT that came with a WIT."""
    request = presented.get("request")
    readable = _request_readable(request)
    if not readable:                                                      # 3.5 rule 3
        found.add(20, "workload_malformed")
    jws = read_jws(presented["proof"])
    if jws is None or jws.header.get("typ") != "wpt+jwt":                 # WIMSE-WPT 2: `typ` is `wpt+jwt`
        found.add(21, "workload_malformed")
        return
    header, claims = jws.header, jws.payload
    signed = False
    if confirmed is not None:
        if header.get("alg") != confirmed["alg"]:                         # 3.5 rule 2
            found.add(22, "invalid_proof")
        signed = signed_by(confirmed, confirmed["alg"], jws)
        if not signed:
            found.add(23, "invalid_proof")
    audience, expires, jti, wth = (claims.get(name) for name in ("aud", "exp", "jti", "wth"))
    # WIMSE-WPT 2: `aud`, `exp`, `jti` and `wth` are required.
    if not (isinstance(audience, str) and is_number(expires) and isinstance(jti, str) and jti and isinstance(wth, str)):
        found.add(24, "workload_malformed")
    if now_ms is not None:
        if is_number(expires) and _within(now_ms, end_s=expires, tolerance_s=reading.tolerance_s):
            found.add(25, "workload_expired")                            # 3.2 rule 6
        if _outlives(reading, "wpt", expires, None, now_ms):
            found.add(26, "workload_malformed")                          # 3.2 rule 7
    if readable:
        if not _names_target(audience, settings, request["path"]):         # 3.5 rule 3
            found.add(27, "audience_mismatch")
    if isinstance(wth, str) and wth != token_hash(wit_token):            # 3.5 rule 5
        found.add(28, "workload_proof_unbound")
    request = request if isinstance(request, dict) else {}
    transaction = request.get("transactionToken")
    tth = claims.get("tth")
    if (tth != token_hash(transaction)) if transaction is not None else ("tth" in claims):
        found.add(29, "workload_proof_unbound")
    others = request.get("otherTokens") or {}
    oth = claims.get("oth")
    covered = isinstance(oth, dict) if "oth" in claims else True
    if covered:
        oth = oth or {}
        covered = (all(name in others and value == token_hash(others[name]) for name, value in oth.items())
                   and all(name in oth for name in others))
    if not covered:
        found.add(30, "workload_proof_unbound")
    if "htm" in claims and claims["htm"] != request.get("method"):
        found.add(31, "workload_proof_unbound")
    # 3.5 rule 4: whether the `jti` was accepted before from this sending workload, asked of the
    # record once the other checks held (or, read with `records_early`, once the WPT is signed).
    if not isinstance(jti, str) or not signed:
        return
    if not reading.records_early and found.found:
        return
    if record.fails is not None:
        found.add(32, record.fails)
        return
    if (sender, jti) in record.seen:
        found.add(32, "workload_replayed")
        return
    record.seen.add((sender, jti))


def identity_findings(vector_input, presented, reading, record):
    """3.2 rule 1, then the form's rules: the Findings, and the identity a verified presentation
    states (3.6). Raises CannotCheck for an X.509-SVID."""
    found = Findings()
    forms = [member for member in FORM_MEMBERS if member in presented]
    if len(forms) != 1:                                                   # 3.2 rule 1
        found.add(0, "workload_malformed")
        return found, None
    if forms[0] == "x509Svid":
        raise CannotCheck("x509-svid")
    if forms[0] == "svid":
        identity = jwt_svid_findings(vector_input, presented["svid"], reading, found)
    else:
        identity = wit_findings(vector_input, presented, reading, found, record)
    return found, identity


def verify_identity(vector_input, reading):
    """The vector's presentation verified as `reading` reads the text, after the presentations it
    states were made before it (CONFORMANCE.md `earlier`), with one record for all of them."""
    record = Record(vector_input)
    for earlier in vector_input.get("earlier") or []:
        identity_findings(vector_input, earlier, reading, record)
    return identity_findings(vector_input, vector_input["presented"], reading, record)


# ---------------------------------------------------------------------------------------------
# The deployment credential: 4.1, 4.2, 5.2 and 6.1.
# ---------------------------------------------------------------------------------------------

DEPLOYMENT_CONTEXT = ["https://www.w3.org/ns/credentials/v2", "https://kya-os.org/ns/workload/v1"]
DEPLOYMENT_TYPE = ["VerifiableCredential", "AgentDeploymentCredential"]
# 4.1: "A DID in `issuer` or `credentialSubject.id` is a `did:key`, `did:web` or `did:webvh` DID, of
# at most 1,048,576 characters, ... the method name, then colon-separated parts of the characters `A`
# to `Z`, `a` to `z`, `0` to `9`, `.`, `_` and `-`, and percent-encoded octets, the last part not
# empty."
_DEPLOYMENT_DID = re.compile(r"did:(?:key|web|webvh):(?:(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})*:)*(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})+")
MAX_DID_LENGTH = 1_048_576
# 4.1: `credentialStatus` holds "at most 8" entries, `registration.status` "1 to 8".
MAX_STATUS_ENTRIES = 8


def is_deployment_did(value):
    return isinstance(value, str) and len(value) <= MAX_DID_LENGTH and _DEPLOYMENT_DID.fullmatch(value) is not None


def is_date_time(value):
    """4.1: "an [RFC3339] 5.6 date-time with its offset from UTC given ...; a 60th second is not
    one"."""
    return rfc3339_ms(value) is not None


def _is_integer(value):
    return is_number(value) and value == int(value)


def status_entry_well_formed(entry):
    """4.2, and 6.1 rule 1's count of an entry's messages."""
    if not isinstance(entry, dict):
        return False
    if "id" in entry and not isinstance(entry["id"], str):
        return False
    if entry.get("type") != "BitstringStatusListEntry" or entry.get("statusPurpose") not in ("revocation", "suspension"):
        return False
    if not (isinstance(entry.get("statusListCredential"), str) and entry["statusListCredential"]):
        return False
    if not (isinstance(entry.get("statusListIndex"), str) and re.fullmatch(r"[0-9]+", entry["statusListIndex"])):
        return False
    size = entry.get("statusSize", 1)
    if not (_is_integer(size) and size >= 1):
        return False
    count = None
    if "statusMessage" in entry:
        messages = entry["statusMessage"]
        if not (isinstance(messages, list) and all(isinstance(m, dict) and isinstance(m.get("status"), str)
                                                    and isinstance(m.get("message"), str) for m in messages)):
            return False
        count = len(messages)
    # 6.1 rule 1: "A status entry of 2 bits or more gives exactly 2 to the power of its `statusSize`
    # messages, and one of 1 bit that gives messages gives two."
    if size >= 2:
        return count is not None and size < 64 and count == 2 ** int(size)
    return count is None or count == 2


def _status_list(value, least):
    return (isinstance(value, list) and least <= len(value) <= MAX_STATUS_ENTRIES
            and all(status_entry_well_formed(entry) for entry in value))


def deployment_well_formed(credential):
    """6.1 rule 1: the credential is one 4.1 and 4.2 describe, an I-JSON message with an RFC 8785
    form, whose `proof.expires`, where stated, is a date-time, and each of whose status entries
    gives the messages its size calls for. Members neither names are not read."""
    if not isinstance(credential, dict):
        return False
    try:
        jcs(credential)
    except ValueError:
        return False
    if credential.get("@context") != DEPLOYMENT_CONTEXT or credential.get("type") != DEPLOYMENT_TYPE:
        return False
    if not (isinstance(credential.get("id"), str) and credential["id"]):
        return False
    if not is_deployment_did(credential.get("issuer")) or not is_date_time(credential.get("validFrom")):
        return False
    if "validUntil" in credential and not is_date_time(credential["validUntil"]):
        return False
    subject = credential.get("credentialSubject")
    if not isinstance(subject, dict) or not is_deployment_did(subject.get("id")):
        return False
    workload = subject.get("workload")
    if not isinstance(workload, dict) or not is_workload_spiffe_id(workload.get("spiffeId")):
        return False
    if "registration" in subject and not (isinstance(subject["registration"], dict)
                                          and _status_list(subject["registration"].get("status"), 1)):
        return False
    if "credentialStatus" in credential and not _status_list(credential["credentialStatus"], 0):
        return False
    proof = credential.get("proof")
    if not isinstance(proof, dict) or proof.get("type") != "DataIntegrityProof" or proof.get("cryptosuite") != "eddsa-jcs-2022":
        return False
    if not all(isinstance(proof.get(name), str) for name in ("created", "verificationMethod", "proofPurpose", "proofValue")):
        return False
    if not is_date_time(proof["created"]) or ("expires" in proof and not is_date_time(proof["expires"])):
        return False
    return True


def _subject(credential):
    subject = credential.get("credentialSubject") if isinstance(credential, dict) else None
    return subject if isinstance(subject, dict) else {}


def _spiffe_id_of(credential):
    workload = _subject(credential).get("workload")
    return workload.get("spiffeId") if isinstance(workload, dict) else None


class Trust:
    """What the relying party names for each trust domain (5.2): the Responsible Parties it accepts
    and the deployment issuers it believes, each a lookup that answers with a list or, under
    `issuersUnanswered`, fails."""

    def __init__(self, vector_input):
        self.accepted = vector_input.get("accepted") or {}
        self.unanswered = bool(vector_input.get("issuersUnanswered"))
        self.issuers_given = "deploymentIssuers" in vector_input or self.unanswered
        self.issuers = vector_input.get("deploymentIssuers") or {}

    def accepts(self, trust_domain):
        return None if self.unanswered else list(self.accepted.get(trust_domain) or [])

    def believes(self, trust_domain):
        if not self.issuers_given:
            return []
        return None if self.unanswered else list(self.issuers.get(trust_domain) or [])


def believed_by_5_2(trust, issuer, trust_domain, named):
    """5.2: True, False, or None where the configuration failed to answer and no answer it gave
    believes the issuer ("unless another answer it had already lets it believe the issuer")."""
    accepted, issuers = trust.accepts(trust_domain), trust.believes(trust_domain)
    if named is not None:
        if issuer == named:                                               # case 1
            return None if accepted is None else named in accepted
        if issuers is not None and issuer not in issuers:                # case 2
            return False
        if accepted is not None and named not in accepted:
            return False
        return None if accepted is None or issuers is None else True
    answers = [answer for answer in (accepted, issuers) if answer is not None]
    if any(issuer in answer for answer in answers):
        return True
    return None if len(answers) < 2 else False


def _opens_with(credential_context, proof_context):
    """VC-DI-EDDSA 3.3.2: the document's `@context` "starts with all values contained in the
    proofOptions.@context in the same order"."""
    stated = proof_context if isinstance(proof_context, list) else [proof_context]
    held = credential_context if isinstance(credential_context, list) else [credential_context]
    return held[:len(stated)] == stated


def deployment_findings(vector_input, reading, verifier=None):
    """6.1 rules 1 to 5, each at the place REFERENCE-IMPLEMENTATION.md's order checks it: (1)
    the form, (2) whose word, (3) what the proof is, (4) the window, (5) the agent and the workload,
    (6) the Responsible Party a deployment issuer's credential names, (7) a lookup that failed, (8)
    the proof against the issuer's key, (9) the clock, (10) a DID document that could not be read.
    With `reading.reference` the issuer's DID is resolved only where no place before 8 refuses, as
    the reference resolves it (6.1 rule 2: "SHOULD decide this before it resolves"). The Findings,
    and the verified deployment (6.3)."""
    found = Findings()
    credential = vector_input["credential"]
    expect = vector_input.get("expect") or {}
    named = expect.get("responsibleParty")
    trust = Trust(vector_input)
    credential_is = credential if isinstance(credential, dict) else {}
    issuer = credential_is.get("issuer")
    subject = _subject(credential)
    spiffe_id = _spiffe_id_of(credential)
    trust_domain = trust_domain_named(spiffe_id)

    if not deployment_well_formed(credential):                            # rule 1
        found.add((1, 0), "deployment_malformed")

    # Rule 2, as 5.2 reads it, at the places the reference checks it: the issuer at 2, and the
    # Responsible Party a deployment issuer's credential names at 6; a lookup that failed at 7.
    believed = believed_by_5_2(trust, issuer, trust_domain, named) if isinstance(issuer, str) and trust_domain else False
    if believed is None:
        found.add((7, 0), "runtime_error")
    elif not believed:
        found.add((6, 0) if _refused_at_6(trust, issuer, trust_domain, named) else (2, 0), "untrusted_issuer")

    # Rule 3, what needs no DID document.
    proof = credential_is.get("proof")
    is_one_proof = isinstance(proof, dict) and proof.get("type") == "DataIntegrityProof" and proof.get("cryptosuite") == "eddsa-jcs-2022"
    signature = method_id = None
    of_issuer = False
    if not is_one_proof:
        found.add((3, 0), "invalid_proof")
    else:
        value = proof.get("proofValue")
        signature = base58btc(value[1:]) if isinstance(value, str) and value.startswith("z") else None
        if signature is None or len(signature) != 64:
            found.add((3, 1), "invalid_proof")
            signature = None
        if "@context" in proof and not _opens_with(credential_is.get("@context"), proof["@context"]):
            found.add((3, 2), "invalid_proof")
        if proof.get("proofPurpose") != "assertionMethod":
            found.add((3, 3), "key_not_authorized")
        method_id = proof.get("verificationMethod")
        of_issuer = isinstance(issuer, str) and names_a_key_of(method_id, issuer)
        if not of_issuer:
            found.add((3, 4), "key_not_authorized")

    # Rule 4.
    clock = None if vector_input.get("clockFails") else vector_input["nowMs"]
    start = rfc3339_ms(credential_is.get("validFrom"))
    ends = [end for end in (rfc3339_ms(credential_is.get("validUntil")),
                            rfc3339_ms(proof.get("expires")) if isinstance(proof, dict) else None) if end is not None]
    end = min(ends) if ends else None
    if clock is None:
        found.add((9, 0), "runtime_error")
    else:
        tolerance_ms = reading.tolerance_s * 1000
        if end is not None and clock > end + tolerance_ms:
            found.add((4, 0), "deployment_expired")
        if start is not None and clock < start - tolerance_ms:
            found.add((4, 1), "deployment_not_yet_valid")

    # Rule 5.
    if "agent" in expect and subject.get("id") != expect["agent"]:
        found.add((5, 0), "deployment_mismatch")
    if "workload" in expect and spiffe_id != expect["workload"]:
        found.add((5, 1), "deployment_mismatch")

    # Rule 3, against the issuer's DID document (SPEC-ENTITY-CARD.md Appendix D.6 and 4.1.2 rule
    # 5(l), as attestation_codes.py reads them).
    verifier = verifier or Verifier(vector_input)
    resolve = is_one_proof and of_issuer and is_deployment_did(issuer)
    if reading.reference and found.found and found.first_place() < (8, 0):
        resolve = False
    if resolve:
        try:
            key = assertion_method_key(verifier.resolve(issuer), issuer, method_id)
            if signature is not None and not eddsa_jcs_2022_verifies(credential_is, proof, key, signature):
                found.add((8, 1), "invalid_proof")
        except Refusal as refusal:
            found.add((10, 0) if refusal.code == "did_unavailable" else (8, 0), refusal.code)

    if found.found:
        return found, None
    deployment = {
        "id": credential_is["id"], "issuer": issuer, "agent": subject["id"], "workload": spiffe_id,
        "trustDomain": trust_domain,
        "status": credential_is.get("credentialStatus", []),
        # 5.2: "A verifier reads the credential's registration entries only in case 1"; 6.3.
        "registration": subject.get("registration", {}).get("status", []) if named is not None and issuer == named else [],
    }
    if end is not None:
        # 6.1 rule 4: an end read to the millisecond is "the last at or before it".
        deployment["validUntil"] = math.floor(end)
    if named is not None:
        deployment["responsibleParty"] = named
    return found, deployment


def _refused_at_6(trust, issuer, trust_domain, named):
    """REFERENCE-IMPLEMENTATION.md step 6: an issuer that is not the Responsible Party named, which
    the reference believes at step 2 (from `deploymentIssuers`, or from `accepted` where none is
    given), and refuses where that party is not accepted, or where no `deploymentIssuers` is
    given."""
    if named is None or issuer == named:
        return False
    if trust.issuers_given:
        issuers = trust.believes(trust_domain)
        return issuers is not None and issuer in issuers
    accepted = trust.accepts(trust_domain)
    return accepted is not None and issuer in accepted


# ---------------------------------------------------------------------------------------------
# Holding the vectors to what the text gives.
# ---------------------------------------------------------------------------------------------

def _show(value):
    if value is None:
        return "(none)"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _transient_of(codes):
    kinds = {code in TRANSIENT for code in codes}
    return kinds.pop() if len(kinds) == 1 else None


def is_x509(vector):
    presented = vector["input"].get("presented") or {}
    return vector["category"] == "workload-identity" and [m for m in FORM_MEMBERS if m in presented] == ["x509Svid"]


def _verdict(vector, reading):
    """(found, report, DID documents asked for) of a vector as `reading` reads it."""
    if vector["category"] == "agent-deployment":
        verifier = Verifier(vector["input"])
        found, deployment = deployment_findings(vector["input"], reading, verifier)
        return found, None if deployment is None else {"deployment": deployment}, verifier.did_resolutions
    found, identity = verify_identity(vector["input"], reading)
    return found, None if found.found or identity is None else {"identity": identity}, 0


def _differ(found, vid, field, want, got):
    if want != got:
        found.append("{}: {} expected {}, computed {}".format(vid, field, _show(want), _show(got)))


def normative_mismatches(vector_file, verbose=False):
    """Each vector of a file of the normative suite, read with each tolerance of TOLERANCES and,
    for a workload, with a WPT's `jti` recorded late and early: the outcome, the same under each;
    the codes it gives, as the set of the codes it allows, equal to the set the rules broken give,
    under every reading; `transient` given where those codes agree, and only then; the verified
    deployment or identity whole; and no `didResolutions`, which only the reference suite gives."""
    found = []
    for vector in vector_file["vectors"]:
        if is_x509(vector):
            continue
        vid, expected = vector["id"], vector.get("expectedReport") or {}
        readings = [Reading(tolerance) for tolerance in TOLERANCES]
        if vector["category"] == "workload-identity":
            readings += [Reading(tolerance, records_early=True) for tolerance in TOLERANCES]
        verdicts = [_verdict(vector, reading) for reading in readings]
        outcomes = {"fail" if f.found else "pass" for f, _, _ in verdicts}
        if len(outcomes) > 1:
            found.append("{}: decides differently under the tolerances or the recording 3.5 rule 4 allows".format(vid))
            continue
        codes = sorted({code for f, _, _ in verdicts for code in f.codes()})
        if verbose:
            print("{}: {} {}".format(vid, outcomes, codes))
        _differ(found, vid, "outcome", vector["expected"], outcomes.pop())
        want = expected.get("code")
        allowed = sorted(want) if isinstance(want, list) else ([want] if want is not None else [])
        _differ(found, vid, "code", ", ".join(allowed) or None, ", ".join(codes) or None)
        if codes:
            _differ(found, vid, "transient", expected.get("transient"), _transient_of(codes))
        for name in ("deployment", "identity"):
            reports = [report.get(name) if report else None for _, report, _ in verdicts]
            if any(r != reports[0] for r in reports):
                found.append("{}: {} differs under the tolerances".format(vid, name))
            _differ(found, vid, name, expected.get(name), reports[0])
        if "didResolutions" in expected:
            found.append("{}: didResolutions stated, which only the reference suite states".format(vid))
    return found


def reference_mismatches(vector_file, verbose=False):
    """Each vector of the reference suite, its file overlaid with the reference's reports, held to
    the reading of REFERENCE-IMPLEMENTATION.md's order: its outcome, the reference's code and
    whether it is transient, the verified deployment or identity, and, for a deployment, the DID
    documents asked for: none for a credential the reference refuses before it resolves the
    issuer's DID, which the reference report then states as `didResolutions` 0."""
    found = []
    reading = Reading(REFERENCE_TOLERANCE_SECONDS, reference=True, lifetimes=REFERENCE_LIFETIMES)
    for vector in vector_file["vectors"]:
        if is_x509(vector):
            continue
        vid = vector["id"]
        expected = vector.get("referenceReport") or vector.get("expectedReport") or {}
        findings, report, resolutions = _verdict(vector, reading)
        code = findings.first()
        if verbose:
            print("{}: {} (place {})".format(vid, code, findings.first_place()))
        _differ(found, vid, "outcome", vector["expected"], "fail" if findings.found else "pass")
        _differ(found, vid, "code", expected.get("code"), code)
        if "transient" in expected and code is not None:
            _differ(found, vid, "transient", expected["transient"], code in TRANSIENT)
        for name in ("deployment", "identity"):
            _differ(found, vid, name, expected.get(name), report.get(name) if report else None)
        if "didResolutions" in expected:
            _differ(found, vid, "didResolutions", expected["didResolutions"], resolutions)
        elif vector["category"] == "agent-deployment" and findings.found and findings.first_place() < (8, 0):
            found.append("{}: refused before the issuer's DID is resolved, and its reference report states no didResolutions 0".format(vid))
    return found


def reference_only_mismatches(reference_file):
    """Each vector the reference suite holds whole: one whose outcome the text leaves to the
    verifier, a lifetime it accepts (3.2 rule 7) or when it records a WPT's `jti` (3.5 rule 4), so
    that the normative suite could not hold it; a vector the text decides alike under each choice
    belongs in the normative suite."""
    found = []
    for vector in reference_file["vectors"]:
        readings = [Reading(0), Reading(0, lifetimes=REFERENCE_LIFETIMES), Reading(0, records_early=True)]
        outcomes = {"fail" if _verdict(vector, reading)[0].found else "pass" for reading in readings}
        if len(outcomes) == 1:
            found.append("{}: decides alike under every choice the text leaves, so the normative suite holds it".format(vector["id"]))
    return found


CATEGORIES = ("agent-deployment", "workload-identity")


def suite_files(category):
    """The normative file of `category`, and its overlay of the reference suite."""
    return (read_json((HERE / "vectors" / (category + ".json")).read_text(encoding="utf-8")),
            read_json((HERE / "reference" / (category + ".json")).read_text(encoding="utf-8")))


def not_read(vector_file):
    """The vectors of `vector_file` this checker does not read: the X.509-SVIDs."""
    return [vector["id"] for vector in vector_file["vectors"] if is_x509(vector)]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--reference", action="store_true",
                        help="hold each code to the reference's (the reference suite), not to the codes the normative suite allows")
    parser.add_argument("--verbose", action="store_true", help="print each vector's computed codes")
    args = parser.parse_args(argv)
    started = time.perf_counter()
    found, total, skipped = [], 0, 0
    for category in CATEGORIES:
        vector_file, reference_file = suite_files(category)
        if args.reference:
            vector_file = with_reference(vector_file, reference_file)
            found.extend(reference_mismatches(vector_file, args.verbose))
        else:
            found.extend(normative_mismatches(vector_file, args.verbose))
            found.extend(reference_only_mismatches(reference_file))
        total += len(vector_file["vectors"])
        skipped += len(not_read(vector_file))
    for line in found:
        print(line)
    differing = {line.split(":", 1)[0] for line in found}
    print("{} of {} vectors match ({}, {:.2f} s); {} X.509-SVID vectors not read, which the TypeScript reference alone checks".format(
        total - skipped - len(differing), total - skipped, "reference suite" if args.reference else "normative suite",
        time.perf_counter() - started, skipped))
    if found:
        print("RESULT: FAIL ({} mismatches)".format(len(found)))
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
