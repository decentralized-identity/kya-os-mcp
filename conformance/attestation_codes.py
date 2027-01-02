#!/usr/bin/env python3
"""A second implementation of the Entity Card attestation rules, written from the specification
text and checked against the vectors, that derives the codes of every `entity-card-attestation.json`
vector and compares them with the vector's `expected` and `expectedReport`. It shows that a second
reading of the text gives the vectors' reports; it does not show that the text admits no other.

It reads SPEC-ENTITY-CARD.md (4.1.1, 4.1.2 with its seven rules and the five steps of "Deciding a
requirement", 9.2, 10.3, 11.1, 11.2, Appendix D.6) and SPEC.md (6.2, 6.6, 6.10, 7.8), and the
documents they cite (VC Data Model 1.1 and 2.0, VC Data Integrity, eddsa-jcs-2022, Bitstring Status
List v1.0, W3C Controlled Identifiers v1.0, RFC 3339, RFC 3986, RFC 4648, RFC 7515, RFC 7638,
RFC 8785). It shares no code with the TypeScript
reference: RFC 8785 comes from strict_json.py, Ed25519 from ed25519.py, the 6.6 reading of an
`encodedList` from base64url.py, the 8.3 covered request from card_proof.py, and the 7.8 digest of a
delegation hop from signed_form.py.

Where the specification leaves a choice to the Verifier, or where this checker stands in for a check
the vectors' harness does not make (the accountability verifier's hop proofs, for one), the choice is
a named constant or function below, marked ASSUMPTION or CHOICE, with the section it stands in for.
Each place the text settles is marked with the section that settles it.

It reads the text twice. verify_card gives the one code the reference gives, by the first rule a
credential breaks, and `--reference` holds each vector to it, as the reference suite
(conformance/reference/) does. every_card_code gives every code the rules allow where a credential
or the Card breaks more than one, and by default each vector of the normative suite is held to it:
a code the vector lists must be one the rules allow, and every code they allow must be listed. By
default it also checks that each vector the reference suite holds whole leaves the Verifier a
choice of code, so that the normative suite could not hold it.

    python3 conformance/attestation_codes.py [--reference] [--tolerance SECONDS] [--vectors PATH] [--verbose]

prints one line per mismatch, `<vector id>: <field> expected X, computed Y`, then `RESULT: PASS` or
`RESULT: FAIL (<n> mismatches)`, and exits non-zero on any mismatch. `--vectors` reads that file alone,
with no reference suite file. Python 3.9 or later, stdlib only.
"""

import argparse
import base64
import hashlib
import re
import sys
import time
import zlib
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
# The modules beside this script are imported from its directory, as verify.py imports them, and a
# run leaves no bytecode cache there.
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True

from base64url import encoded_list_bytes  # noqa: E402
from card_proof import card_proof_request_hash_binds, covered_claims  # noqa: E402
from ed25519 import ed25519_verify  # noqa: E402
from signed_form import credential_digest  # noqa: E402
from strict_json import jcs, nests_deeper_than, read_json  # noqa: E402

# ---------------------------------------------------------------------------------------------
# Names the specification fixes.
# ---------------------------------------------------------------------------------------------

BASE_V2 = "https://www.w3.org/ns/credentials/v2"
BASE_V1 = "https://www.w3.org/2018/credentials/v1"
ATTESTATION_CONTEXT = "https://kya-os.org/ns/attestation/v1"
CAPABILITY_CONTEXT = "https://kya-os.org/ns/capability/v1"
KYC = "KYCCredential"
KYB = "KYBCredential"
KINDS = (KYC, KYB)
LEVELS = ("IAL1", "IAL2", "IAL3")
BSL_ENTRY = "BitstringStatusListEntry"
# Rule 7: of the four purposes Bitstring Status List v1.0 2.1 defines, two are read, and `refresh`
# and `message` are skipped; any other purpose has no checker.
READ_PURPOSES = ("revocation", "suspension")
# SPEC-ENTITY-CARD 4.1.2: "The transient codes are `did_unavailable`, `status_unavailable`,
# `deadline_exceeded` and `runtime_error` ... no other code is transient (Appendix D.6)."
TRANSIENT = frozenset(("did_unavailable", "status_unavailable", "deadline_exceeded", "runtime_error"))
# SPEC-ENTITY-CARD 9.5: "The default trusted-issuer allowlist is `["did:web:example.com"]`".
DEFAULT_TRUSTED_ISSUERS = ("did:web:example.com",)

# ---------------------------------------------------------------------------------------------
# Choices the specification leaves to the Verifier, and assumptions for checks not made here.
# ---------------------------------------------------------------------------------------------

# CHOICE (SPEC-ENTITY-CARD 4.1.2 rule 6, SPEC.md 6.6): "A Verifier MAY hold each bound with a clock
# tolerance of no more than 600 seconds." Any value from 0 to 600 conforms; --tolerance sets it.
CLOCK_TOLERANCE_SECONDS = 0

# Rule 1(i): "Its arrays and objects nest no more than 64 levels deep, the protocol's nesting bound".
MAX_CREDENTIAL_NESTING = 64

# Rule 4: the issuers trusted are those the requirements of its kind name "for both parties where
# the Card names its own `id` as its `responsibleParty` and the credential is about that DID, whether
# or not the Card binds the `responsibleParty`".

# ASSUMPTION (SPEC-ENTITY-CARD 10.3, 11.1 step 3): 10.3 has the accountability verifier "verify every
# delegation hop's proof"; the vectors' chains carry placeholder proofs, and CONFORMANCE.md says the
# edge "reads no hop proof and no status list". So chain_rules_hold verifies no hop proof and reads
# no hop status. It recomputes everything else 10.2, 10.3 and SPEC.md 6.10 ask of it.

# ASSUMPTION (SPEC-ENTITY-CARD 11.1 step 3, Appendix D.6): an accountability check that gets no
# answer in time cannot decide; D.6 names `deadline_exceeded` for "a check the Verifier depends on
# [that] did not answer within its deadline", and CONFORMANCE.md's `accountabilityUnanswered` says so.
# No vector's result depends on it: where it is used, a `configuration_error` is chosen over it.
ACCOUNTABILITY_UNANSWERED_CODE = "deadline_exceeded"

# ASSUMPTION (Appendix D.6 `configuration_error`: "a verifier it depends on is missing"): a Card that
# names a `responsibleParty` and a vector that gives no `accountability` has no accountability
# verifier, as CONFORMANCE.md's entity-card input describes.
ACCOUNTABILITY_MISSING_CODE = "configuration_error"

# SPEC-ENTITY-CARD 11.1 step 3, Appendix D.6 "A Card's code": an accountability verifier that
# answered that the party does not verify refuses it with `claim_unverified`.
ACCOUNTABILITY_REFUSED_CODE = "claim_unverified"

# SPEC-ENTITY-CARD 11.1 step 4, Appendix D.6 "A Card's code": "A Card whose bit is set is revoked
# with `delegation_revoked`", and one "whose index is at or past the end of its list once the list
# is read, with `delegation_malformed`". The responsible-party-card-revoked and
# responsible-party-card-index-past-end vectors serve the Card's own list and reach each.
CARD_REVOKED_CODE = "delegation_revoked"
CARD_INDEX_PAST_END_CODE = "delegation_malformed"
# 11.1 step 4: "A Card whose entry the checker cannot read, as 4.1.2 rule 7(c) says of a
# credential's entry ... is `delegation_malformed` too, and that is decided from the entry before
# its list is read".
CARD_UNREADABLE_ENTRY_CODE = "delegation_malformed"

# ASSUMPTION (SPEC-ENTITY-CARD 11.1 step 1): the vectors that carry capability credentials inject a
# capability verifier ("with no verifier injected, all capabilities are floored to unverified").
CAPABILITY_VERIFIER_INJECTED = True

# Rule 7(e): "An index at or past the end of the list names no bit ... (`attestation_malformed`)".
INDEX_PAST_END_CODE = "attestation_malformed"

# Rule 1(a): "its `credentialSubject` is one object, or an array that holds one object".
ONE_SUBJECT_ARRAY_IS_ONE_SUBJECT = True

# Bound on a status list's inflated bitstring, against a GZIP bomb.
MAX_STATUS_LIST_BYTES = 16 * 1024 * 1024


class Refusal(Exception):
    """A check that refuses, with the Appendix D.6 code it names."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class IndexPastEnd(Refusal):
    """Rule 7(e): an entry whose index is at or past the end of its list, which names no bit."""

    def __init__(self):
        super().__init__(INDEX_PAST_END_CODE)


# ---------------------------------------------------------------------------------------------
# Small readers: DIDs, dates, base64url, base58btc.
# ---------------------------------------------------------------------------------------------

_DID = re.compile(r"did:[a-z0-9]+:(?:(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})*:)*(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})+")


def is_did(value):
    """SPEC-ENTITY-CARD 4.1.1: "a DID as [DID-CORE] 3.1 writes one"; "A DID URL, which adds a path,
    a query or a fragment to a DID, is not one". DID-CORE 3.1's ABNF, nothing looser."""
    return isinstance(value, str) and _DID.fullmatch(value) is not None


_UNRESERVED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-_")


def _percent_decode(segment):
    out = bytearray()
    index = 0
    raw = segment.encode("utf-8")
    while index < len(raw):
        if raw[index:index + 1] == b"%":
            pair = raw[index + 1:index + 3]
            if len(pair) != 2 or not all(c in b"0123456789abcdefABCDEF" for c in pair):
                return None
            out.append(int(pair, 16))
            index += 3
        else:
            out.append(raw[index])
            index += 1
    return bytes(out)


def _web_location_normal(location):
    """Rule 4: "a `did:web` DID with its host's ASCII letters in lower case ... and each segment decoded and written
    again with ASCII letters, digits, `.`, `-` and `_` as they are and every other character as `%`
    and two upper-case hexadecimal digits per UTF-8 byte"."""
    out = []
    for place, segment in enumerate(location.split(":")):
        decoded = _percent_decode(segment)
        if decoded is None:
            return None
        # Rule 4: "A `did:web` DID whose segment, decoded, is not UTF-8 has no normal form".
        try:
            decoded.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if place == 0:
            decoded = bytes(b + 32 if 65 <= b <= 90 else b for b in decoded)
        out.append("".join(chr(b) if b in _UNRESERVED else "%{:02X}".format(b) for b in decoded))
    return ":".join(out)


def normal_did(did):
    """Rule 4's normal form: did:web with its location normal; did:webvh with its SCID as written
    and its location after it normal; any other DID as written. None for a value that is no DID."""
    if not isinstance(did, str):
        return None
    if did.startswith("did:web:"):
        location = _web_location_normal(did[len("did:web:"):])
        return None if location is None else "did:web:" + location
    if did.startswith("did:webvh:"):
        rest = did[len("did:webvh:"):]
        scid, colon, location = rest.partition(":")
        # Rule 4: "A `did:webvh` DID with no location after its SCID ... has no normal form".
        if not colon:
            return None
        location = _web_location_normal(location)
        return None if location is None else "did:webvh:" + scid + ":" + location
    return did


def same_did(a, b):
    """Rule 4 and 11.1 step 2: compared "as one DID, a `did:web` DID's host with its ASCII letters in either case and each
    segment in one percent-encoding, and a `did:webvh` DID's location after its SCID as a `did:web`
    DID's", any other DID as written."""
    na, nb = normal_did(a), normal_did(b)
    return na is not None and na == nb


def in_normal_form(did):
    return isinstance(did, str) and normal_did(did) == did


# [0-9], never \d, which in a str pattern matches every Unicode decimal digit (RFC 3339 5.6 DIGIT is ASCII).
_RFC3339 = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?([Zz]|[+-][0-9]{2}:[0-9]{2})")


def _days_from_civil(year, month, day):
    year -= month <= 2
    era = year // 400
    yoe = year - era * 400
    doy = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def rfc3339_ms(value):
    """SPEC.md 6.6: "A date is an [RFC3339] 5.6 date-time, which always states its offset from UTC
    ... a date-time no calendar has, such as the 30th of February or a 60th second, [is] not [a date]
    either." The instant in epoch milliseconds, held exactly as a Fraction however many digits its
    fraction of a second has, so no bound is read wider than it is stated, or None for anything that
    is not such a date."""
    if not isinstance(value, str):
        return None
    match = _RFC3339.fullmatch(value)
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(match.group(n)) for n in range(1, 7))
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days_in = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    if not (1 <= month <= 12 and 1 <= day <= days_in[month - 1] and hour <= 23 and minute <= 59 and second <= 59):
        return None
    offset = match.group(8)
    shift = 0
    if offset not in ("Z", "z"):
        oh, om = int(offset[1:3]), int(offset[4:6])
        if oh > 23 or om > 59:
            return None
        shift = (oh * 60 + om) * (1 if offset[0] == "+" else -1)
    fraction = match.group(7)
    millis = Fraction(fraction) * 1000 if fraction else 0
    seconds = _days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second - shift * 60
    return seconds * 1000 + millis


_B64URL = re.compile(r"[A-Za-z0-9_-]*")


def strict_base64url(segment):
    """Rule 1(d): "base64url as RFC 7515 2 writes it, with no set bits past its last byte, as RFC
    4648 3.5 has an encoder write them, so each JWT has one spelling". None for any other text."""
    if not isinstance(segment, str) or _B64URL.fullmatch(segment) is None or len(segment) % 4 == 1:
        return None
    data = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    if base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii") != segment:
        return None
    return data


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58btc(text):
    value = 0
    for character in text:
        place = _BASE58.find(character)
        if place < 0:
            return None
        value = value * 58 + place
    body = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
    return b"\0" * (len(text) - len(text.lstrip("1"))) + body


def as_list(value):
    if isinstance(value, list):
        return value
    return [] if value is None else [value]


def lists_type(value, name):
    """Rule 7(a): "An entry whose `type` is an array is a `BitstringStatusListEntry` when the array
    lists that type, wherever it lists it"; a string `type` lists itself."""
    return value == name or (isinstance(value, list) and name in value)


def is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def issuer_id(value):
    """VC Data Model: `issuer` is a URL or an object whose `id` is one."""
    if isinstance(value, dict):
        return value.get("id")
    return value


# ---------------------------------------------------------------------------------------------
# DID resolution, served from the vector (did:key from the DID itself).
# ---------------------------------------------------------------------------------------------


class Verifier:
    """What one Card's verification holds: the vector's resolver, lists and clock, and how many DID
    documents it asked for (CONFORMANCE.md `didResolutions`)."""

    def __init__(self, vector_input):
        self.did_documents = vector_input.get("didDocuments") or {}
        self.status_lists = vector_input.get("statusLists")  # None: no status-list checker
        self.now_ms = vector_input.get("nowMs", int(time.time() * 1000))
        self.did_resolutions = 0

    def resolve(self, did):
        """Appendix D.6 "Read failures": a DID document not served is `did_unavailable` ("the
        resolver found no document and says no why"); one that is "not a document of the DID", "as
        its `id` is not the DID, or its `verificationMethod`, where it states one, is not a list of
        conforming verification methods, each a map whose `id`, `type` and `controller` are
        non-empty strings, or a verification relationship it states is not a list", is
        `did_invalid`, "whatever resolver read it". A did:key is read from the DID itself, as the
        conformance runner leaves an adapter to, so only a DID the vector serves counts as a
        resolution, as the runner counts its `resolveDid` calls."""
        if isinstance(did, str) and did.startswith("did:key:"):
            return did_key_document(did)
        self.did_resolutions += 1
        document = self.did_documents.get(did)
        if document is None:
            raise Refusal("did_unavailable")
        if not isinstance(document, dict) or document.get("id") != did:
            raise Refusal("did_invalid")
        if "verificationMethod" in document:
            methods = document["verificationMethod"]
            if not isinstance(methods, list) or not all(_conforming(method) for method in methods):
                raise Refusal("did_invalid")
        if any(name in document and not isinstance(document[name], list) for name in VERIFICATION_RELATIONSHIPS):
            raise Refusal("did_invalid")
        return document


# Appendix D.6: "the verification relationships [CID] §2.3 defines".
VERIFICATION_RELATIONSHIPS = ("authentication", "assertionMethod", "keyAgreement", "capabilityInvocation", "capabilityDelegation")


def _conforming(method):
    """A conforming verification method: "a map whose `id`, `type` and `controller` are non-empty
    strings" (rule 5(k), Appendix D.6)."""
    return isinstance(method, dict) and all(
        isinstance(method.get(name), str) and method.get(name) for name in ("id", "type", "controller"))


def did_key_document(did):
    """The did:key method's document: one Ed25519 key, `z` and the base58btc of 0xed01 and the key,
    listed under `assertionMethod` with the multibase value as its fragment. Appendix D.6: "The DID
    is a `did:key` that does not decode to an Ed25519 public key, the multibase base58btc value (`z`)
    of the multicodec header `0xed 0x01` and 32 bytes" is `did_invalid`, decided "from the DID alone,
    before it asks a resolver and whatever one would answer"."""
    multikey = did[len("did:key:"):]
    raw = base58btc(multikey[1:]) if multikey.startswith("z") else None
    if raw is None or len(raw) != 34 or raw[:2] != b"\xed\x01":
        raise Refusal("did_invalid")
    method = {"id": did + "#" + multikey, "type": "Multikey", "controller": did, "publicKeyMultibase": multikey}
    return {"id": did, "verificationMethod": [method], "assertionMethod": [method["id"]]}


def _absolute(did, method_id):
    if isinstance(method_id, str) and method_id.startswith("#"):
        return did + method_id
    return method_id


def assertion_method_key(document, did, method_id):
    """Rule 5(k): the document lists the key under `assertionMethod` "by reference or embedded",
    and "it is looked for only among the methods in `verificationMethod` and those
    `assertionMethod` embeds"; it "is a conforming verification method" whose "`controller` is the
    issuer's DID"; "An id that more than one of those methods has ... names no method". Otherwise
    `key_not_authorized`.
    Rule 5(l): a listed key that is not a usable Ed25519 key is `did_invalid`."""
    listed = False
    embedded = []
    for entry in as_list(document.get("assertionMethod")):
        if isinstance(entry, str) and _absolute(did, entry) == method_id:
            listed = True
        elif isinstance(entry, dict):
            embedded.append(entry)
            if _absolute(did, entry.get("id")) == method_id:
                listed = True
    if not listed:
        raise Refusal("key_not_authorized")
    candidates = [m for m in as_list(document.get("verificationMethod")) + embedded
                  if isinstance(m, dict) and _absolute(did, m.get("id")) == method_id]
    if len(candidates) != 1:
        raise Refusal("key_not_authorized")
    method = candidates[0]
    if not _conforming(method):
        raise Refusal("key_not_authorized")
    if method.get("controller") != did:
        raise Refusal("key_not_authorized")
    return usable_ed25519_key(method)


def first_assertion_method_id(document, did):
    """SPEC-ENTITY-CARD 4.1.2 rule 5(k): for a JWT "when its header states no `kid`, the first key
    the document lists under `assertionMethod`"."""
    entries = as_list(document.get("assertionMethod"))
    if not entries:
        raise Refusal("key_not_authorized")
    first = entries[0]
    return _absolute(did, first.get("id") if isinstance(first, dict) else first)


# Rule 5(l): a usable key is "no encoding of a point of small order, of order 1, 2, 4 or 8, its sign
# bit set or clear and its encoding canonical or not". Those points are (0, 1), (0, -1), the two of
# y = 0, and the four whose double has y = 0. On -x^2 + y^2 = 1 + d x^2 y^2, a double has y = 0 when
# x^2 = -y^2, so 2 y^2 = 1 - d y^4, and y^2 = (-1 +- sqrt(1 + d)) / d. The y of each, and y + p
# where that is below 2^255, is an encoding of it with the sign bit masked off.
_P = 2 ** 255 - 19
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _sqrt_mod_p(value):
    """A square root of `value` modulo p, or None when it has none (p = 5 mod 8, RFC 8032 5.1.3)."""
    value %= _P
    root = pow(value, (_P + 3) // 8, _P)
    if root * root % _P != value:
        root = root * _SQRT_M1 % _P
    return root if root * root % _P == value else None


def _small_order_ys():
    ys = {0, 1, _P - 1}
    s = _sqrt_mod_p(1 + _D)
    for root in (s, -s % _P):
        y = _sqrt_mod_p((root - 1) * pow(_D, _P - 2, _P))
        if y is not None:
            ys.update({y, -y % _P})
    return frozenset(ys)


_SMALL_ORDER_YS = _small_order_ys()


def small_order_encoding(key):
    """Whether the 32 bytes `key` encode a point of small order, canonically or not, either sign."""
    y = int.from_bytes(key, "little") & ((1 << 255) - 1)
    return y in _SMALL_ORDER_YS or (y >= _P and y - _P in _SMALL_ORDER_YS)


# Rule 5(l): "the first of `publicKeyJwk`, `publicKeyMultibase` and `publicKeyBase58` the
# verification method states", "taken in that order and not in the order the document writes them".
KEY_MEMBERS = ("publicKeyJwk", "publicKeyMultibase", "publicKeyBase58")


def usable_ed25519_key(method):
    """Rule 5(l) / Appendix D.6 `did_invalid`: "a 32-byte Ed25519 public key ... that is no encoding
    of a point of small order", the one "the first of `publicKeyJwk`, `publicKeyMultibase` and
    `publicKeyBase58` the verification method states gives, taken in that order", a member stated as
    `null` included (4.1.2 **Checks**), "whatever the others state": a `publicKeyJwk` "whose `kty`
    is `OKP` and `crv` is `Ed25519` gives it as its `x`", which is "the key's 32 bytes in base64url
    as RFC 7515 §2 writes it", with no set bits past its last byte (strict_base64url), and "no
    member of the JWK but `kty`, `crv` and `x` is read"; a `publicKeyMultibase` is a Multikey, "the
    multibase prefix `z` and then, in base58btc, the header `0xed 0x01` and the 32 bytes of the
    key"; and a `publicKeyBase58` the key alone in base58btc. A key of 32 bytes that encodes no point is usable
    by that rule, and verifies no signature (rule 5(m), `invalid_proof`)."""
    member = next((name for name in KEY_MEMBERS if name in method), None)
    value = method[member] if member is not None else None
    key = None
    if member == "publicKeyJwk":
        if isinstance(value, dict) and value.get("kty") == "OKP" and value.get("crv") == "Ed25519":
            key = strict_base64url(value.get("x"))
    elif member == "publicKeyMultibase":
        if isinstance(value, str) and value.startswith("z"):
            raw = base58btc(value[1:])
            if raw is not None and len(raw) == 34 and raw[:2] == b"\xed\x01":
                key = raw[2:]
    elif member == "publicKeyBase58":
        if isinstance(value, str):
            key = base58btc(value)
    if key is None or len(key) != 32 or small_order_encoding(key):
        raise Refusal("did_invalid")
    return key


def _context_entries(container):
    """The entries of `container`'s `@context`: an array as it is, any other value one entry, and
    none when it states no `@context`."""
    if "@context" not in container:
        return []
    value = container["@context"]
    return value if isinstance(value, list) else [value]


def eddsa_jcs_2022_verifies(document_with_proof, proof, key, signature, legacy_shape=False):
    """VC-DI-EDDSA 3.3.2: the signature is over SHA-256(JCS(proof configuration)) then
    SHA-256(JCS(document without its proof)), the document's `@context` replaced by the proof's when
    the proof states one ("Check that the securedDocument.@context starts with all values contained in
    the proofOptions.@context in the same order"). `legacy_shape`: SPEC.md 6.10, for 1.x, on a
    delegation or a status list, "a proof without `proof.@context` whose configuration, as signed,
    includes the credential's `@context`" is accepted too; SPEC-ENTITY-CARD 4.1.2 rule 5(m) says
    that allowance "does not apply to a credential a Card carries"."""
    configuration = {name: value for name, value in proof.items() if name != "proofValue"}
    document = {name: value for name, value in document_with_proof.items() if name != "proof"}
    configurations = [configuration]
    if "@context" in configuration:
        signed = _context_entries(configuration)
        if not same_json(_context_entries(document)[:len(signed)], signed):
            return False
        document["@context"] = configuration["@context"]
    elif legacy_shape and "@context" in document:
        configurations.append(dict(configuration, **{"@context": document["@context"]}))
    try:
        document_hash = hashlib.sha256(jcs(document, unsafe_integers=True)).digest()
        for candidate in configurations:
            data = hashlib.sha256(jcs(candidate, unsafe_integers=True)).digest() + document_hash
            if ed25519_verify(key, data, signature):
                return True
    except ValueError:
        return False
    return False


# ---------------------------------------------------------------------------------------------
# Rule 1: well formed (`attestation_malformed`).
# ---------------------------------------------------------------------------------------------


class Credential:
    """What rule 1 reads of a credential: its form, model, issuer, subject, window and status."""

    form = None          # "object" or "jwt"
    model = None         # "2.0" or "1.1"
    body = None          # the credential: the object, the JWT payload, or the VC-JWT's `vc` claim
    issuer = None        # the issuer's DID as the credential spells it
    subject = None       # the credentialSubject object
    subject_id = None    # the subject's DID
    header = None        # JWT header
    signing_input = None  # JWT: header and payload segments
    signature = None     # JWT signature bytes
    proof = None         # object: its `proof` member as stated
    starts = ()
    ends = ()
    status_entries = ()

    @property
    def types(self):
        return as_list(self.body.get("type"))

    @property
    def context(self):
        return self.body.get("@context")


def _single_subject(value):
    if isinstance(value, dict):
        return value
    if ONE_SUBJECT_ARRAY_IS_ONE_SUBJECT and isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict):
        return value[0]
    return None


def _model_of(body):
    """Rule 1(b): "its `type` lists `VerifiableCredential`, and its `@context` lists the model's base
    context first"."""
    if not isinstance(body, dict) or "VerifiableCredential" not in as_list(body.get("type")):
        return None
    context = body.get("@context")
    if not isinstance(context, list) or not context:
        return None
    return {BASE_V2: "2.0", BASE_V1: "1.1"}.get(context[0])


def _status_entries(body):
    """Rule 1(g): "Its `credentialStatus`, when it states one, is an object or an array of objects,
    each stating its `type` as a string or a non-empty array of strings ... and each
    `BitstringStatusListEntry` stating its `statusPurpose` as a string". None when it breaks that.
    **Checks**: a member is stated "whatever its value, `null` included", so `null` breaks it."""
    if "credentialStatus" not in body:
        return []
    value = body["credentialStatus"]
    entries = value if isinstance(value, list) else [value]
    for entry in entries:
        if not isinstance(entry, dict):
            return None
        kind = entry.get("type")
        if not (isinstance(kind, str) or (isinstance(kind, list) and kind and all(isinstance(t, str) for t in kind))):
            return None
        if lists_type(kind, BSL_ENTRY) and not isinstance(entry.get("statusPurpose"), str):
            return None
    return entries


def _window(credential, body, proof, claims=None):
    """Rule 1(e)/(f): "It states its window with its model's members only, `validFrom` and
    `validUntil` in 2.0, and in 1.1 `expirationDate` and `issuanceDate`, which 1.1 requires and a
    VC-JWT may state as its `nbf`"; "Each date of its window, these members and its proof's
    `expires` (rule 6), is an RFC 3339 date-time with its offset from UTC"; "A JWT's `exp` and `nbf`
    are each a finite NumericDate." `claims` is a JWT's payload, whose `nbf` and `exp` are stated
    when it holds them, `null` included (**Checks**). Returns False when it breaks them."""
    claims = claims if claims is not None else {}
    own, other = (("validFrom", "validUntil"), ("issuanceDate", "expirationDate"))
    if credential.model == "1.1":
        own, other = other, own
    if any(name in body for name in other):
        return False
    if credential.model == "1.1" and "issuanceDate" not in body and "nbf" not in claims:
        return False
    starts, ends = [], []
    for name in own:
        if name in body:
            instant = rfc3339_ms(body[name])
            if instant is None:
                return False
            (starts if name in ("validFrom", "issuanceDate") else ends).append(instant)
    # "its proof's `expires`": that of each proof rule 5(a) reads.
    for read in read_proofs(proof) or []:
        if "expires" in read:
            instant = rfc3339_ms(read["expires"])
            if instant is None:
                return False
            ends.append(instant)
    for name, bucket in (("nbf", starts), ("exp", ends)):
        if name in claims:
            value = claims[name]
            if not is_number(value) or value != value or value in (float("inf"), float("-inf")):
                return False
            bucket.append(value * 1000)
    credential.starts, credential.ends = tuple(starts), tuple(ends)
    return True


def rule1_well_formed(vc):
    """SPEC-ENTITY-CARD 4.1.2 rule 1, "It is well formed (`attestation_malformed`), which a Verifier
    checks before its issuer is resolved", checks (a) to (i). The Credential read, or None."""
    if isinstance(vc, dict):
        return _rule1_object(vc)
    if isinstance(vc, str):
        return _rule1_jwt(vc)
    return None


def _rule1_object(vc):
    credential = Credential()
    credential.form = "object"
    credential.body = vc
    # (i) "Its arrays and objects nest no more than 64 levels deep ... a credential as an object is
    # level 1, its `proof` included".
    if nests_deeper_than(vc, MAX_CREDENTIAL_NESTING):
        return None
    # (h) "A credential as an object has an RFC 8785 form ... no number that is not finite and no
    # string that is not well-formed Unicode."
    try:
        jcs(vc, unsafe_integers=True)
    except ValueError:
        return None
    # (b)
    credential.model = _model_of(vc)
    if credential.model is None:
        return None
    # (a) "names one issuer DID and one subject DID"
    credential.issuer = issuer_id(vc.get("issuer"))
    credential.subject = _single_subject(vc.get("credentialSubject"))
    if not is_did(credential.issuer) or credential.subject is None or not is_did(credential.subject.get("id")):
        return None
    credential.subject_id = credential.subject["id"]
    # (a) "A credential as an object is one that states a `proof`, whatever its value": an object
    # that states none is of neither form; one that states any is held to one proof by rule 5(a).
    if "proof" not in vc:
        return None
    credential.proof = vc["proof"]
    # (e), (f)
    if not _window(credential, vc, credential.proof):
        return None
    # (g)
    entries = _status_entries(vc)
    if entries is None:
        return None
    credential.status_entries = tuple(entries)
    # (i) "A credential as an object whose proof states an `@context` states that same `@context`."
    # Each proof rule 5(a) reads.
    for read in read_proofs(credential.proof) or []:
        if "@context" in read and not same_json(read["@context"], vc.get("@context")):
            return None
    return credential


def same_json(first, second) -> bool:
    """Whether two JSON values are one value, as RFC 8785 writes each: Python's `==` takes `true`
    for `1` and `false` for `0`, which JSON does not, so values are compared as written."""
    try:
        return jcs(first, unsafe_integers=True) == jcs(second, unsafe_integers=True)
    except ValueError:
        return False


def _json_segment(data):
    try:
        value = read_json(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    # (i) "a JWT's header and payload are each counted from their outermost array or object".
    if nests_deeper_than(value, MAX_CREDENTIAL_NESTING):
        return None
    return value if isinstance(value, dict) else None


def _rule1_jwt(token):
    credential = Credential()
    credential.form = "jwt"
    parts = token.split(".")
    if len(parts) != 3:
        return None
    # (d) each of the three parts is base64url as RFC 7515 writes it
    decoded = [strict_base64url(part) for part in parts]
    if any(part is None for part in decoded):
        return None
    header, payload = _json_segment(decoded[0]), _json_segment(decoded[1])
    if header is None or payload is None:
        return None
    # (c) "Its header's `kid`, when it states one, is a string, as RFC 7515 4.1.4 requires".
    if "kid" in header and not isinstance(header["kid"], str):
        return None
    credential.header = header
    credential.signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    credential.signature = decoded[2]
    # (c) "a 1.1 credential in a VC-JWT's `vc` claim, or a 2.0 credential that is the payload"
    if "vc" in payload:
        body, expected_model = payload["vc"], "1.1"
    else:
        body, expected_model = payload, "2.0"
    credential.model = _model_of(body)
    if credential.model != expected_model:
        return None
    credential.body = body
    # (c) iss / issuer, sub / credentialSubject.id
    iss, sub = payload.get("iss"), payload.get("sub")
    stated_issuer = issuer_id(body.get("issuer")) if "issuer" in body else None
    if "iss" in payload and "issuer" in body and iss != stated_issuer:
        return None
    if credential.model == "2.0":
        if "issuer" not in body:
            return None  # "a 2.0 credential states its `issuer` ... so a JWT's `iss` alone does not name it"
        credential.issuer = stated_issuer
    else:
        credential.issuer = stated_issuer if "issuer" in body else iss
    credential.subject = _single_subject(body.get("credentialSubject"))
    if credential.subject is None:
        return None
    if "sub" in payload and "id" in credential.subject and not same_json(sub, credential.subject.get("id")):
        return None
    credential.subject_id = credential.subject.get("id", sub)
    # (a)
    if not is_did(credential.issuer) or not is_did(credential.subject_id):
        return None
    # (e), (f)
    if not _window(credential, body, None, payload):
        return None
    # (g)
    entries = _status_entries(body)
    if entries is None:
        return None
    credential.status_entries = tuple(entries)
    return credential


# ---------------------------------------------------------------------------------------------
# Rules 2 to 7.
# ---------------------------------------------------------------------------------------------


def rule2_kind(credential, kind):
    """Rule 2: "Its own `type` lists the attestation's `type` and no other kind this version
    defines, its `@context` is as **Context** says, and its subject's `verificationLevel` and
    `provider` are as the table above says for its kind (`attestation_malformed`)". Context: the
    attestation context "second, right after" the base context."""
    types = credential.types
    if kind not in types or any(other in types for other in KINDS if other != kind):
        return False
    context = credential.context
    if len(context) < 2 or context[1] != ATTESTATION_CONTEXT:
        return False
    subject = credential.subject
    if kind == KYC and subject.get("verificationLevel") not in LEVELS:
        return False
    if "provider" in subject and not (isinstance(subject["provider"], str) and subject["provider"]):
        return False
    return True


def kind_can_be_about(kind, entity_type):
    """**About**: "a `KYCCredential` only where the `entityType` is `human`, and a `KYBCredential`
    only where it is not"."""
    return (kind == KYC) == (entity_type == "human")


def rule4_trusted(credential, trusted):
    """Rule 4: "Its issuer is one the Verifier trusts for it, and the credential spells it in normal
    form (`untrusted_issuer`)"; compared "as one DID"; trusted "only in normal form"."""
    issuer = credential.issuer
    return in_normal_form(issuer) and any(same_did(issuer, candidate) for candidate in trusted)


def _verification_method_of_issuer(value, issuer):
    """Rule 5(c): "the credential's issuer as the same string, then `#` and a fragment of at least
    one character, written as RFC 3986 [RFC3986] §3.5 writes a `fragment`, as [DID-CORE] §3.2
    writes a DID URL's, so a DID URL with no path and no query"."""
    return isinstance(value, str) and value.startswith(issuer + "#") and _key_fragment(value[len(issuer) + 1:])


def _key_fragment(value):
    """Rule 5(c): "a fragment of at least one character, written as RFC 3986 [RFC3986] §3.5 writes a
    `fragment`": `fragment = *( pchar / "/" / "?" )`."""
    return len(value) > 0 and _URI_FRAGMENT.fullmatch(value) is not None


# The place in rule 5 of each check whose refusal can decide among the proofs of a proof set.
RULE5_RANK = {"a": 0, "b": 1, "c": 2, "d": 3, "e": 4, "k": 5, "did_invalid": 6}


def read_proofs(proof):
    """Rule 5(a): the proofs a Verifier reads, "each `DataIntegrityProof` of the `eddsa-jcs-2022`
    cryptosuite" its `proof` states "as one object or as a member of the proof set its `proof`
    states as an array of objects", and no other; None when `proof` is neither an object nor an
    array of objects."""
    stated = proof if isinstance(proof, list) else [proof]
    if not all(isinstance(member, dict) for member in stated):
        return None
    return [member for member in stated
            if member.get("type") == "DataIntegrityProof" and member.get("cryptosuite") == "eddsa-jcs-2022"]


def _refuse_first(refusals):
    """Raises the refusal of the check rule 5 names first among `refusals`, ("refused", rank, code)."""
    if refusals:
        raise Refusal(min(refusals, key=lambda refusal: refusal[1])[2])


def _unresolved_proof_check(proof, issuer):
    """Rule 5 (a) to (e) for one proof read: ("refused", rank, code), or ("passed", proof, its
    verificationMethod, its signature)."""
    # (a) "nor is a proof that states `previousProof`, a member of a proof chain"
    if "previousProof" in proof:
        return ("refused", RULE5_RANK["a"], "invalid_proof")
    # (b) "made for `assertionMethod` (`key_not_authorized` for a proof made for another or no purpose)"
    if proof.get("proofPurpose") != "assertionMethod":
        return ("refused", RULE5_RANK["b"], "key_not_authorized")
    # (c)
    method_id = proof.get("verificationMethod")
    if not _verification_method_of_issuer(method_id, issuer):
        return ("refused", RULE5_RANK["c"], "key_not_authorized")
    # (d) "a base58btc multibase Ed25519 signature (`invalid_proof`)"
    value = proof.get("proofValue")
    signature = base58btc(value[1:]) if isinstance(value, str) and value.startswith("z") else None
    if signature is None or len(signature) != 64:
        return ("refused", RULE5_RANK["d"], "invalid_proof")
    # (e) "Its `created`, when it states one, is a date as SPEC.md 6.6 defines one ..., written with its `T`
    # and any `Z` in upper case as an `xsd:dateTimeStamp` writes them (`invalid_proof`)"
    if "created" in proof and (rfc3339_ms(proof["created"]) is None
                               or isinstance(proof["created"], str) and any(c in proof["created"] for c in "tz")):
        return ("refused", RULE5_RANK["e"], "invalid_proof")
    return ("passed", proof, method_id, signature)


def rule5_proof(verifier, credential):
    """Rule 5: "Its proof verifies under a key its issuer's DID document lists under
    `assertionMethod`." The checks that need no DID document first, (a) to (e) for an object and (f)
    to (i) for a JWT, "and resolves the issuer only for a proof that passes them"; then (j) to (m).
    Raises Refusal with the rule's code."""
    issuer = credential.issuer
    if credential.form == "object":
        # (a) "carries at least one `DataIntegrityProof` of the `eddsa-jcs-2022` cryptosuite, as its
        # `proof` or as a member of the proof set its `proof` states as an array of objects
        # (`invalid_proof`)"; "A Verifier reads each such proof and no other".
        proofs = read_proofs(credential.proof)
        if not proofs:
            raise Refusal("invalid_proof")
        # "Where it reads more than one proof ... of the checks they fail, the one this list names
        # first decides"; (a) to (e) for each before the issuer is resolved.
        checked = [_unresolved_proof_check(proof, issuer) for proof in proofs]
        _refuse_first([c for c in checked if c[0] == "refused"])
        document = verifier.resolve(issuer)                          # (j), once
        keys, refusals = [], []
        for _, proof, method_id, signature in checked:
            try:
                keys.append((proof, assertion_method_key(document, issuer, method_id), signature))  # (k), (l)
            except Refusal as refusal:
                refusals.append(("refused", RULE5_RANK[refusal.code if refusal.code == "did_invalid" else "k"], refusal.code))
        _refuse_first(refusals)
        for proof, key, signature in keys:                            # (m)
            if not eddsa_jcs_2022_verifies(credential.body, proof, key, signature):
                raise Refusal("invalid_proof")
        return
    header = credential.header
    # (f) "signed with the `alg` `EdDSA`, or `Ed25519` (`invalid_proof`)"
    if header.get("alg") not in ("EdDSA", "Ed25519"):
        raise Refusal("invalid_proof")
    # (g) "Its header states neither `crit` nor `b64` (`invalid_proof`)"
    if "crit" in header or "b64" in header:
        raise Refusal("invalid_proof")
    # (h) "Its header's `kid`, when it states one, is written as an object's `verificationMethod` is,
    # or as `#` and such a fragment alone (`key_not_authorized`)"
    kid = header.get("kid")
    if "kid" in header and not (_verification_method_of_issuer(kid, issuer)
                                or (isinstance(kid, str) and kid.startswith("#") and _key_fragment(kid[1:]))):
        raise Refusal("key_not_authorized")
    # (i) "Its signature is 64 bytes (`invalid_proof`)"
    if len(credential.signature) != 64:
        raise Refusal("invalid_proof")
    document = verifier.resolve(issuer)                              # (j)
    method_id = _absolute(issuer, kid) if "kid" in header else first_assertion_method_id(document, issuer)
    key = assertion_method_key(document, issuer, method_id)          # (k), (l)
    if not ed25519_verify(key, credential.signing_input, credential.signature):  # (m)
        raise Refusal("invalid_proof")


def rule6_window(verifier, credential):
    """Rule 6: "The Verifier's clock is inside its window: at or after the latest start ... and at or
    before the earliest end ... (`attestation_not_yet_valid`, `attestation_expired`)", each bound held
    with CLOCK_TOLERANCE_SECONDS."""
    tolerance = CLOCK_TOLERANCE_SECONDS * 1000
    now = verifier.now_ms
    # "A clock both past the end and before the start ... gives `attestation_expired`."
    if credential.ends and now > min(credential.ends) + tolerance:
        raise Refusal("attestation_expired")
    if credential.starts and now < max(credential.starts) - tolerance:
        raise Refusal("attestation_not_yet_valid")


def rule7_status(verifier, credential, keeper):
    """Rule 7: "each status entry it states, but those (a) leaves unread, is read ... and its bit is
    clear". (a) a `BitstringStatusListEntry` of the purpose `refresh` or `message` is not read, and
    "An entry of another type is never left unread for the purpose it states"; "Whether the Verifier
    has a checker for each entry, and whether that checker can read it (c), is decided before any list
    is read: the entries are taken in the credential's order, each held to (b) and then to (c), and the
    first check an entry fails gives the code" (`configuration_error`, `attestation_malformed`); then
    each entry in order, "the first set bit is the verdict, though an entry before it could not
    be read"; "When no entry's bit is set, the credential is refused with the code of the first entry
    that could not be read"."""
    to_read = []
    for entry in credential.status_entries:
        purpose = entry.get("statusPurpose")
        bitstring = lists_type(entry.get("type"), BSL_ENTRY)
        if bitstring and purpose in ("refresh", "message"):
            continue
        if verifier.status_lists is None or not bitstring or purpose not in READ_PURPOSES:
            raise Refusal("configuration_error")
        _readable_entry(entry)
        to_read.append(entry)
    first_unread = None
    for entry in to_read:
        try:
            bit_set = read_status_entry(verifier, entry, keeper, id_may_be_absent=True)
        except Refusal as refusal:
            if first_unread is None:
                first_unread = refusal.code
            continue
        if bit_set:
            raise Refusal("attestation_revoked" if entry["statusPurpose"] == "revocation" else "attestation_suspended")
    if first_unread is not None:
        raise Refusal(first_unread)


# ---------------------------------------------------------------------------------------------
# Reading a status list (SPEC.md 6.6, Bitstring Status List v1.0, Appendix D.6).
# ---------------------------------------------------------------------------------------------

# Rule 7(c): "a string of the ASCII digits 0 to 9, which may open with zeros".
_DIGITS = re.compile(r"[0-9]+")


def _at_most_2_53_less_1(digits):
    """Whether the ASCII digits `digits` write a value of at most 2^53 - 1, read without converting a
    string longer than the 16 digits of 2^53 - 1, which Python refuses past 4300 digits."""
    significant = digits.lstrip("0")
    return len(significant) < 16 or (len(significant) == 16 and int(significant) <= 2**53 - 1)


def _readable_entry(entry):
    """Rule 7(c) "The checker can read the entry (`attestation_malformed`)": Bitstring Status List
    v1.0 2.1 `statusListIndex` "an arbitrary size integer greater than or equal to 0, expressed as a
    string in base 10", which rule 7(c) bounds: "a value of at most 2^53 - 1, as SPEC.md §6.6 bounds
    it"; `statusListCredential` an absolute URL; SPEC.md 6.6 "an `id` it states MUST
    NOT be the URL of its list", a `statusSize` "an integer greater than zero", and 1 for these
    purposes. A member stated as `null` is stated (SPEC-ENTITY-CARD 4.1.2 **Checks**)."""
    url = entry.get("statusListCredential")
    index = entry.get("statusListIndex")
    if not isinstance(index, str) or _DIGITS.fullmatch(index) is None or not _at_most_2_53_less_1(index):
        raise Refusal("attestation_malformed")
    # "its `statusListCredential` is a string that is an absolute URL"
    if not isinstance(url, str) or not _absolute_url(url):
        raise Refusal("attestation_malformed")
    if "id" in entry and entry["id"] == url:
        raise Refusal("attestation_malformed")
    # "its `statusSize`, when it states one, is 1": the JSON number 1, written 1 or 1.0 alike.
    size = entry.get("statusSize", 1)
    if isinstance(size, bool) or not isinstance(size, (int, float)) or size != 1:
        raise Refusal("attestation_malformed")
    return url, int(index.lstrip("0") or "0")


# SPEC.md 6.6: an absolute URL is "a `URI` as RFC 3986 [RFC3986] §3 defines one". The grammar of
# RFC 3986 sections 2 and 3, rule by rule, in ASCII character classes alone.
_URI_UNRESERVED = r"A-Za-z0-9\-._~"
_URI_SUB_DELIMS = r"!$&'()*+,;="
_URI_PCT_ENCODED = r"%[0-9A-Fa-f]{2}"
_URI_PCHAR = "(?:[" + _URI_UNRESERVED + _URI_SUB_DELIMS + ":@]|" + _URI_PCT_ENCODED + ")"
_URI_DEC_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])"
_URI_IPV4ADDRESS = r"\.".join([_URI_DEC_OCTET] * 4)
_URI_H16 = r"[0-9A-Fa-f]{1,4}"
_URI_LS32 = "(?:" + _URI_H16 + ":" + _URI_H16 + "|" + _URI_IPV4ADDRESS + ")"


def _URI_h16s(least, most):
    """`least` to `most` of RFC 3986's `h16 ":"`."""
    return "(?:" + _URI_H16 + ":){" + str(least) + "," + str(most) + "}"


# IPv6address: the nine forms of RFC 3986 3.2.2, `[ *n( h16 ":" ) h16 ] "::"` opening all but the first.
_URI_IPV6ADDRESS = "|".join("(?:" + form + ")" for form in [
    _URI_h16s(6, 6) + _URI_LS32,
    "::" + _URI_h16s(5, 5) + _URI_LS32,
    "(?:" + _URI_H16 + ")?::" + _URI_h16s(4, 4) + _URI_LS32,
    "(?:" + _URI_h16s(0, 1) + _URI_H16 + ")?::" + _URI_h16s(3, 3) + _URI_LS32,
    "(?:" + _URI_h16s(0, 2) + _URI_H16 + ")?::" + _URI_h16s(2, 2) + _URI_LS32,
    "(?:" + _URI_h16s(0, 3) + _URI_H16 + ")?::" + _URI_H16 + ":" + _URI_LS32,
    "(?:" + _URI_h16s(0, 4) + _URI_H16 + ")?::" + _URI_LS32,
    "(?:" + _URI_h16s(0, 5) + _URI_H16 + ")?::" + _URI_H16,
    "(?:" + _URI_h16s(0, 6) + _URI_H16 + ")?::",
])
_URI_IP_LITERAL = r"\[(?:" + _URI_IPV6ADDRESS + r"|v[0-9A-Fa-f]+\.[" + _URI_UNRESERVED + _URI_SUB_DELIMS + r":]+)\]"
# reg-name; an IPv4address is one too, so `host` needs no third alternative.
_URI_REG_NAME = "(?:[" + _URI_UNRESERVED + _URI_SUB_DELIMS + "]|" + _URI_PCT_ENCODED + ")*"
_URI_USERINFO = "(?:[" + _URI_UNRESERVED + _URI_SUB_DELIMS + ":]|" + _URI_PCT_ENCODED + ")*"
_URI_AUTHORITY = "(?:" + _URI_USERINFO + "@)?(?:" + _URI_IP_LITERAL + "|" + _URI_REG_NAME + ")(?::[0-9]*)?"
_URI_SEGMENT = _URI_PCHAR + "*"
_URI_SEGMENT_NZ = _URI_PCHAR + "+"
_URI_HIER_PART = ("(?://" + _URI_AUTHORITY + "(?:/" + _URI_SEGMENT + ")*"          # "//" authority path-abempty
              + "|/(?:" + _URI_SEGMENT_NZ + "(?:/" + _URI_SEGMENT + ")*)?"      # path-absolute
              + "|" + _URI_SEGMENT_NZ + "(?:/" + _URI_SEGMENT + ")*"            # path-rootless
              + "|)")                                                  # path-empty
_URI_QUERY = "(?:" + _URI_PCHAR + "|[/?])*"
_URI_FRAGMENT = re.compile(_URI_QUERY)
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:")
_URI = re.compile(_SCHEME.pattern + _URI_HIER_PART + r"(?:\?" + _URI_QUERY + ")?(?:#" + _URI_QUERY + ")?")


def _absolute_url(url):
    """SPEC.md 6.6: whether `url` is "a `URI` as RFC 3986 [RFC3986] §3 defines one", whole: a
    string with white space or a character outside ASCII anywhere is not one. Whether its host can
    be reached is no part of it: a read of one that cannot fails as any read fails."""
    return _URI.fullmatch(url) is not None


# Rule 7(d): "what is served, with the JSON whitespace around it ... removed, or the JSON string it is".
_JSON_WHITESPACE = " \t\n\r"


def _looks_like_compact_jws(text):
    parts = text.split(".")
    return len(parts) == 3 and all(_B64URL.fullmatch(part) for part in parts) and bool(parts[0])


def _list_format(document):
    """SPEC.md 6.6: "A list is of a format when it is typed as that format's list in both places its
    specification names". A list typed so in one place only "is of neither format, and a verifier MAY
    refuse it" (refused here)."""
    subject = document.get("credentialSubject")
    subject_type = subject.get("type") if isinstance(subject, dict) else None
    types = as_list(document.get("type"))
    if "BitstringStatusListCredential" in types and lists_type(subject_type, "BitstringStatusList"):
        return "bitstring"
    if "StatusList2021Credential" in types and lists_type(subject_type, "StatusList2021"):
        return "2021"
    return None


def _list_proof_verifies(verifier, document):
    """SPEC.md 6.6: "A verifier that reads a status list ... MUST verify its proof"; "they mean
    something only when the list's proof verifies under a key that `issuer` lists under
    `assertionMethod`". CHOICE: only an eddsa-jcs-2022 proof is checked; a list secured with any other
    proof is read as one whose proof does not verify (no vector serves another). A signer whose DID
    document cannot be read is refused with that document's code (Appendix D.6); any other failure
    is a proof that does not verify."""
    proof = document.get("proof")
    issuer = issuer_id(document.get("issuer"))
    if not isinstance(proof, dict) or not is_did(issuer):
        return False
    method_id = proof.get("verificationMethod")
    if "verificationMethod" in proof and not (isinstance(method_id, str) and method_id):
        return False
    if proof.get("proofPurpose", "assertionMethod") != "assertionMethod":
        return False
    if (proof.get("type") != "DataIntegrityProof" or proof.get("cryptosuite") != "eddsa-jcs-2022"
            or "proofPurpose" not in proof):
        return False
    value = proof.get("proofValue")
    if not isinstance(value, str):
        return False
    signature = base58btc(value[1:]) if value.startswith("z") else None
    if signature is None or len(signature) != 64:
        return False
    if method_id is not None and not (method_id.startswith("#") or method_id.startswith(issuer + "#")):
        return False
    signer_document = verifier.resolve(issuer)  # a failure here carries the DID document's code
    try:
        method = _absolute(issuer, method_id) if method_id is not None else first_assertion_method_id(signer_document, issuer)
        key = assertion_method_key(signer_document, issuer, method)
    except Refusal as refusal:
        if refusal.code == "did_invalid":
            raise
        return False
    return eddsa_jcs_2022_verifies(document, proof, key, signature, legacy_shape=True)


def _inflate(encoded):
    """SPEC.md 6.6 Encoding: "the multibase prefix `u` followed by the base64url encoding ... of the
    GZIP (RFC 1952) compression of the list's bitstring", and the 1.x legacy forms (base64url.py)."""
    try:
        compressed = encoded_list_bytes(encoded)
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        bits = inflater.decompress(compressed, MAX_STATUS_LIST_BYTES)
        if inflater.unconsumed_tail or not inflater.eof:
            return None
        return bits
    except (ValueError, zlib.error):
        return None


def read_status_entry(verifier, entry, keeper, id_may_be_absent):
    """Read one status entry: whether its bit is set. Raises Refusal with the Appendix D.6 "Read
    failures" code. `keeper` is the one issuer SPEC.md 6.6 gives the entry's URL."""
    url, index = _readable_entry(entry)
    if _SCHEME.match(url).group(0).lower() != "https:":
        # SPEC.md 6.6: "It MUST NOT read over http a URL a credential names" unless configured;
        # D.6: "The Verifier's own policy refused the URL ... for ... its scheme" is `host_refused`.
        raise Refusal("host_refused")
    if url not in verifier.status_lists:
        raise Refusal("status_unavailable")  # CONFORMANCE.md: "a URL it does not give answers 404"
    served = verifier.status_lists[url]
    if isinstance(served, str):
        try:
            served = read_json(served)
        except ValueError:
            # D.6: "secured otherwise than with the embedded proof SPEC.md 6.6 reads, such as a compact
            # JWT" is `status_signer_untrusted`; anything else unreadable is `status_unavailable`.
            raise Refusal("status_signer_untrusted" if _looks_like_compact_jws(served.strip(_JSON_WHITESPACE)) else "status_unavailable")
        if isinstance(served, str):
            raise Refusal("status_signer_untrusted" if _looks_like_compact_jws(served) else "status_unavailable")
    if not isinstance(served, dict):
        raise Refusal("status_unavailable")
    list_format = _list_format(served)
    if list_format is None:
        raise Refusal("status_unavailable")
    # SPEC.md 6.6: "The credential MUST be rejected unless the list's `issuer` is the keeper."
    if not same_did(issuer_id(served.get("issuer")), keeper):
        raise Refusal("status_signer_untrusted")
    if not _list_proof_verifies(verifier, served):
        raise Refusal("status_signer_untrusted")
    # SPEC.md 6.6: the list "states an `id` that is not, byte for byte, the `statusListCredential`
    # URL" is rejected; an absent `id` only where the credential's own issuer keeps the URL alone.
    if "id" in served:
        if served["id"] != url:
            raise Refusal("status_signer_untrusted")
    elif not id_may_be_absent:
        raise Refusal("status_signer_untrusted")
    # SPEC.md 6.6: "rejected when the list's `statusPurpose` does not include the purpose of the
    # credential's status entry"; only a Bitstring Status List list may state an array.
    stated = served["credentialSubject"].get("statusPurpose")
    purpose = entry.get("statusPurpose", "revocation")
    if isinstance(stated, list):
        if list_format != "bitstring" or purpose not in stated:
            raise Refusal("status_signer_untrusted")
    elif stated != purpose:
        raise Refusal("status_signer_untrusted")
    # SPEC.md 6.6 window: "A list past its `validUntil`, or before its `validFrom`, is unresolvable";
    # "the bounds are inclusive"; "A bound a list states that is not a date ... is unresolvable too".
    start_name = "validFrom" if "validFrom" in served else "issuanceDate"
    end_name = "validUntil" if "validUntil" in served else "expirationDate"
    tolerance = CLOCK_TOLERANCE_SECONDS * 1000
    for name, before in ((start_name, True), (end_name, False)):
        if name in served:
            instant = rfc3339_ms(served[name])
            if instant is None:
                raise Refusal("status_unavailable")
            if before and verifier.now_ms < instant - tolerance:
                raise Refusal("status_unavailable")
            if not before and verifier.now_ms > instant + tolerance:
                raise Refusal("status_unavailable")
    bits = _inflate(served["credentialSubject"].get("encodedList"))
    if bits is None:
        raise Refusal("status_unavailable")
    if index >= len(bits) * 8:
        raise IndexPastEnd()
    # Bitstring Status List v1.0 3.2: index 0 is the most significant bit of the first byte.
    return bool(bits[index // 8] & (0x80 >> (index % 8)))


# ---------------------------------------------------------------------------------------------
# Accountability (11.1 step 3) and the Card's own revocation (11.1 step 4).
# ---------------------------------------------------------------------------------------------


class Check:
    """A Card-level check: "verified" / "clear", "refused" (decided), or "undecided" with its code."""

    def __init__(self, state, code=None, root_status_url=None):
        self.state = state
        self.code = code
        self.root_status_url = root_status_url

    @property
    def could_not_decide(self):
        return self.state == "undecided"

    @property
    def refuses(self):
        return self.state in ("refused", "undecided")


def _decimal(text):
    if not isinstance(text, str) or re.fullmatch(r"[0-9]+(\.[0-9]+)?", text) is None:
        return None
    whole, _, fraction = text.partition(".")
    return whole, fraction


def _decimal_le(a, b):
    """SPEC.md 6.10: MaxAmount limits "compared as exact decimals, never rounded or truncated"."""
    (aw, af), (bw, bf) = a, b
    width = max(len(af), len(bf))
    return int(aw + af.ljust(width, "0")) <= int(bw + bf.ljust(width, "0"))


def _hop_window_ok(hop, now_ms):
    """SPEC.md 6.10 Validity window: no hop past its `validUntil`, `expirationDate`, its proof's
    `expires` or a `ValidUntil` caveat's `date`, none before its `validFrom` or `issuanceDate`; each a
    date as 6.6 defines one."""
    tolerance = CLOCK_TOLERANCE_SECONDS * 1000
    ends = [hop.get("validUntil"), hop.get("expirationDate")]
    proof = hop.get("proof")
    if isinstance(proof, dict):
        ends.append(proof.get("expires"))
    for caveat in as_list(hop["credentialSubject"].get("caveats")):
        if isinstance(caveat, dict) and caveat.get("type") == "ValidUntil":
            ends.append(caveat.get("date") if "date" in caveat else "")
    for value in ends:
        if value is None:
            continue
        instant = rfc3339_ms(value)
        if instant is None or now_ms > instant + tolerance:
            return False
    for value in (hop.get("validFrom"), hop.get("issuanceDate")):
        if value is None:
            continue
        instant = rfc3339_ms(value)
        if instant is None or now_ms < instant - tolerance:
            return False
    return True


def _caveats_narrow(parent, child):
    """SPEC.md 6.10 monotone caveats: "no parent caveat may be silently dropped; for a shared caveat
    type, child `MaxAmount <= parent` (same currency ...) and child `ValidUntil <= parent`; a caveat
    of an unknown type ... MUST be replicated verbatim"."""
    parent_caveats = [c for c in as_list(parent.get("caveats")) if isinstance(c, dict)]
    child_caveats = [c for c in as_list(child.get("caveats")) if isinstance(c, dict)]
    for caveat in parent_caveats:
        kind = caveat.get("type")
        if kind == "MaxAmount":
            limit = _decimal(caveat.get("limit"))
            matches = [c for c in child_caveats if c.get("type") == "MaxAmount"
                       and (c.get("currency") == caveat.get("currency") or "currency" not in caveat)]
            if limit is None or not matches:
                return False
            if not any(_decimal(c.get("limit")) is not None and _decimal_le(_decimal(c.get("limit")), limit) for c in matches):
                return False
        elif kind == "ValidUntil":
            bound = rfc3339_ms(caveat.get("date"))
            matches = [rfc3339_ms(c.get("date")) for c in child_caveats if c.get("type") == "ValidUntil"]
            if bound is None or not matches or any(m is None for m in matches) or not any(m <= bound for m in matches):
                return False
        elif caveat not in child_caveats:
            return False
    return True


def chain_rules_hold(card, accountability, now_ms):
    """SPEC-ENTITY-CARD 10.2 and 10.3, SPEC.md 6.10: the accountability verifier "MUST verify every
    delegation hop's proof [ASSUMPTION: not made, see above], check the
    chain's continuity, attenuation, expiry and required revocation status [ASSUMPTION: no hop status
    is read], bind the resolved chain to `delegationRef` and the Card's Entity, confirm the root equals
    `responsibleParty`, and perform the live leaf/proof join when `proofDid` is supplied", and
    authorize that root (the asserted resource owner)."""
    chain = accountability.get("chain")
    if not isinstance(chain, list) or not chain:
        return False
    for hop in chain:
        if not isinstance(hop, dict) or not isinstance(hop.get("credentialSubject"), dict):
            return False
        types = as_list(hop.get("type"))
        if "VerifiableCredential" not in types or "DelegationCredential" not in types:
            return False
        if not _hop_window_ok(hop, now_ms):
            return False
        if not hop["credentialSubject"].get("invoker", hop["credentialSubject"].get("controller")):
            return False  # "a capability MUST name one of them"
    root = chain[0]
    root_subject = root["credentialSubject"]
    # root: parentCapability === invocationTarget; issuer === resource owner; target === resource;
    # the root states no parentCredentialDigest.
    if root_subject.get("parentCapability") != root_subject.get("invocationTarget"):
        return False
    if "resourceOwner" in accountability and root.get("issuer") != accountability["resourceOwner"]:
        return False
    if "resource" in accountability and root_subject.get("invocationTarget") != accountability["resource"]:
        return False
    if "parentCredentialDigest" in root_subject:
        return False
    # 10.2: responsibleParty === issuer(rootVC)
    if card.get("responsibleParty") != root.get("issuer"):
        return False
    for parent, child in zip(chain, chain[1:]):
        ps, cs = parent["credentialSubject"], child["credentialSubject"]
        if ps.get("invoker", ps.get("controller")) != child.get("issuer"):
            return False
        if cs.get("parentCapability") != ps.get("id"):
            return False
        if cs.get("invocationTarget") != ps.get("invocationTarget"):
            return False
        if not set(as_list(cs.get("allowedAction"))) <= set(as_list(ps.get("allowedAction"))):
            return False
        if not _caveats_narrow(ps, cs):
            return False
        if "validUntil" in parent:
            child_end, parent_end = rfc3339_ms(child.get("validUntil")), rfc3339_ms(parent["validUntil"])
            if child_end is None or parent_end is None or child_end > parent_end:
                return False
        if "parentCredentialDigest" in cs:
            try:
                if cs["parentCredentialDigest"] != credential_digest(parent):
                    return False
            except (ValueError, TypeError, KeyError):
                return False
    leaf = chain[-1]["credentialSubject"]
    leaf_delegate = leaf.get("invoker", leaf.get("controller"))
    # 10.2: leafInvoker === proof.did, "when `proofDid` is supplied"
    if "proofDid" in accountability and leaf_delegate != accountability["proofDid"]:
        return False
    # "bind the resolved chain to `delegationRef` and the Card's Entity"
    if leaf_delegate != card.get("id"):
        return False
    if "delegationRef" in card and card["delegationRef"] != ">".join(str(hop.get("id")) for hop in chain):
        return False
    return True


def accountability_check(card, vector_input, now_ms):
    """SPEC-ENTITY-CARD 11.1 step 3: "if `card.responsibleParty` is present, run the accountability
    verifier". None when the Card names no responsible party."""
    if card.get("responsibleParty") is None:
        return None
    if vector_input.get("accountabilityUnanswered") is True:
        return Check("undecided", ACCOUNTABILITY_UNANSWERED_CODE)
    accountability = vector_input.get("accountability")
    if not isinstance(accountability, dict):
        return Check("undecided", ACCOUNTABILITY_MISSING_CODE)
    at = accountability.get("now", now_ms)
    if not chain_rules_hold(card, accountability, at):
        return Check("refused", ACCOUNTABILITY_REFUSED_CODE)
    root_status = accountability["chain"][0].get("credentialStatus")
    root_url = root_status.get("statusListCredential") if isinstance(root_status, dict) else None
    return Check("verified", root_status_url=root_url if isinstance(root_url, str) and root_url else None)


def card_revocation_check(verifier, card, accountability):
    """SPEC-ENTITY-CARD 11.1 step 4 and 10.3: "if the Card declares `revocation`, live-check it";
    "no checker supplied => `{ revoked: true, fresh: false }` with code `configuration_error`"; the
    keeper is the configured issuer, else the Entity, or the verified responsible party at the URL its
    root credential names. None when the Card declares no revocation."""
    entry = card.get("revocation")
    if entry is None:
        return None
    if verifier.status_lists is None:
        return Check("undecided", "configuration_error")
    keeper = card.get("id")
    id_may_be_absent = True
    if accountability is not None and accountability.state == "verified":
        id_may_be_absent = False
        if accountability.root_status_url == (entry.get("statusListCredential") if isinstance(entry, dict) else None):
            keeper = card.get("responsibleParty")
    if not isinstance(entry, dict):
        return Check("refused", "attestation_malformed")
    try:
        _readable_entry(entry)
    except Refusal:
        return Check("refused", CARD_UNREADABLE_ENTRY_CODE)
    try:
        bit_set = read_status_entry(verifier, dict(entry, statusPurpose="revocation"), keeper, id_may_be_absent)
    except IndexPastEnd:
        return Check("refused", CARD_INDEX_PAST_END_CODE)
    except Refusal as refusal:
        # Subject: "A check that refused with a code that is not transient, `configuration_error`
        # or `host_refused` decided that the Card does not bind its `responsibleParty`".
        if refusal.code in TRANSIENT or refusal.code in ("configuration_error", "host_refused"):
            return Check("undecided", refusal.code)
        return Check("refused", refusal.code)
    if bit_set:
        return Check("refused", CARD_REVOKED_CODE)
    return Check("clear")


class Binding:
    """**Subject**: whether the Card binds its responsibleParty."""

    def __init__(self, card, accountability, revocation):
        self.named = card.get("responsibleParty") is not None
        checks = [c for c in (accountability, revocation) if c is not None]
        # "A check that refused with a code that is not transient, `configuration_error` or
        # `host_refused` decided that the Card does not bind its `responsibleParty`"; a Check is
        # "refused" for such a code alone, and "undecided" for any other.
        self.decided_unbound = any(c.state == "refused" for c in checks)
        undecided = [c for c in checks if c.could_not_decide]
        self.undecided = not self.decided_unbound and bool(undecided)
        self.bound = self.named and not self.decided_unbound and not self.undecided
        # "When both could not decide, it is refused with the first of their codes, the
        # accountability check's then the revocation check's, that is not transient, else the
        # accountability check's"
        self.code = None
        if self.undecided:
            not_transient = [c.code for c in undecided if c.code not in TRANSIENT]
            self.code = not_transient[0] if not_transient else undecided[0].code


# ---------------------------------------------------------------------------------------------
# The caller's proof (11.2), for `forCaller`.
# ---------------------------------------------------------------------------------------------


# 8.2: a Verifier may hold a proof's window with a clock skew of its own, "which MUST NOT exceed
# 600 seconds". CHOICE: one told to allow more stops there, where another refuses the setting.
MAX_SKEW_SECONDS = 600


def _thumbprint(jwk):
    return b64url(hashlib.sha256(jcs({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]})).digest())


def caller_proof_did(caller):
    """SPEC-ENTITY-CARD 11.2 steps 1 to 11 over a `card-proof` input. The proof's `did` when it
    verifies, else None. 4.1.2: "a met requirement speaks for the caller only when the caller's
    per-request proof (8) verified and its DID is the Card's `id`, compared as 11.1 step 2"."""
    if not isinstance(caller, dict):
        return None
    proof = caller.get("proof")
    strings = ("prf", "alg", "did", "kid", "audience", "nonce", "requestHash", "jws")
    if (not isinstance(proof, dict) or any(not isinstance(proof.get(n), str) for n in strings)
            or proof["prf"] != "org.kya-os/proof.v1" or not is_number(proof.get("created")) or not is_number(proof.get("expires"))):
        return None                                                            # 1 malformed_proof
    if proof["kid"].split("#")[0] != proof["did"]:
        return None                                                            # 2
    if proof["audience"] != caller.get("expectedAudience"):
        return None                                                            # 5
    if not card_proof_request_hash_binds(proof["requestHash"], caller["request"]):
        return None                                                            # 6
    now = caller["nowMs"] / 1000.0
    skew = min(caller.get("skewSeconds", 0), MAX_SKEW_SECONDS)                 # 8.2
    created, expires = proof["created"], proof["expires"]
    if not expires > created or expires - created > 60 or created > now + skew or expires < now - skew:
        return None                                                            # 7
    keys = [k for k in caller.get("jwks", {}).get("keys", []) if isinstance(k, dict)]
    key = next((k for k in keys if k.get("kid") == proof["kid"]), None)
    if key is None or key.get("kty") != "OKP" or key.get("crv") != "Ed25519":
        return None                                                            # 3
    published = [k for k in keys if isinstance(k.get("kid"), str) and k["kid"].split("#")[0] == proof["did"]]
    if _thumbprint(key) not in [_thumbprint(k) for k in published if k.get("kty") == "OKP"]:
        return None                                                            # 4
    if proof["alg"] != "EdDSA":
        return None                                                            # 8: step 3 took an Ed25519 key
    parts = proof["jws"].split(".")
    if len(parts) != 3 or parts[1] != "":
        return None
    header = _json_segment(strict_base64url(parts[0]) or b"")
    public = strict_base64url(key.get("x"))
    signature = strict_base64url(parts[2])
    if header is None or header.get("alg") != proof["alg"] or public is None or signature is None:
        return None
    signing_input = (parts[0] + "." + b64url(jcs(covered_claims(proof)))).encode("ascii")
    if not ed25519_verify(public, signing_input, signature):
        return None                                                            # 9
    cnf = proof.get("cnf")
    if cnf is not None and (not isinstance(cnf, dict) or cnf.get("jkt") != _thumbprint(key)):
        return None                                                            # 10 cnf_key_mismatch
    token = caller.get("tokenCnfJkt")
    if token is not None and (cnf is None or cnf.get("jkt") != token):
        return None                                                            # 10
    if caller.get("omitNonceSeam"):
        return None                                                            # 11 nonce_seam_missing
    return proof["did"]


# ---------------------------------------------------------------------------------------------
# Requirements, attestations and the Card (4.1.2, 11.1).
# ---------------------------------------------------------------------------------------------


def take_requirement(requirement):
    """**Required kinds**: "A Verifier MUST NOT take a requirement it could not hold a Card to: of a
    kind it does not recognise, with a `subject` that is not one of the two, with no issuer or one
    that is not a DID, with a level on a kind that states none, with a `required` that is not a
    boolean, or with another member"."""
    allowed = {"type", "subject", "issuers", "minLevel", "required"}
    if (not isinstance(requirement, dict) or set(requirement) - allowed or requirement.get("type") not in KINDS
            or requirement.get("subject") not in ("entity", "responsibleParty")
            or not isinstance(requirement.get("issuers"), list) or not requirement["issuers"]
            or not all(is_did(i) for i in requirement["issuers"])
            or ("minLevel" in requirement and (requirement["type"] != KYC or requirement["minLevel"] not in LEVELS))
            or ("required" in requirement and not isinstance(requirement["required"], bool))):
        raise TypeError("a requirement the Verifier cannot take: {!r}".format(requirement))
    return requirement


class Attestation:
    """What the Verifier knows of one attestation once it has checked it."""

    def __init__(self, kind):
        self.kind = kind
        self.recognized = kind in KINDS
        self.checked = False
        self.verified = False
        self.code = None
        self.credential = None  # the Credential rule 1 read, when it kept rule 1

    @property
    def level(self):
        if self.credential is None:
            return None
        level = self.credential.subject.get("verificationLevel")
        return level if level in LEVELS else None

    def report(self):
        out = {"recognized": self.recognized, "checked": self.checked, "verified": self.verified}
        if self.code is not None:
            out["code"] = self.code
            out["transient"] = self.code in TRANSIENT
        return out


def parties_named(credential, card):
    """Which of the Card's parties the credential's subject DID names: the Entity, the Card's `id`,
    and the `responsibleParty` the Card states (bound or not). Rule 3: "Its subject is that party when
    the two are one DID, compared as rule 4 compares an issuer with a trusted one, however the
    credential spells it"."""
    parties = set()
    if same_did(credential.subject_id, card.get("id")):
        parties.add("entity")
    if card.get("responsibleParty") is not None and same_did(credential.subject_id, card["responsibleParty"]):
        parties.add("responsibleParty")
    return parties


def check_attestation(verifier, card, entry, requirements, binding):
    """4.1.2 **Not checked** then **Checks** rules 1 to 7, for one `{ type, vc }`."""
    kind = entry.get("type") if isinstance(entry, dict) else None
    attestation = Attestation(kind)
    # Not checked: "an attestation of a kind it does not recognise, one of a kind no requirement names"
    if not attestation.recognized or not any(r["type"] == kind for r in requirements):
        return attestation
    vc = entry.get("vc")
    credential = rule1_well_formed(vc)
    attestation.checked = True
    if credential is None:
        attestation.code = "attestation_malformed"
        return attestation
    attestation.credential = credential
    if not rule2_kind(credential, kind):
        attestation.code = "attestation_malformed"
        return attestation
    named = parties_named(credential, card)
    # Not checked: "one whose credential, once it keeps rules 1 and 2 below, is about the Card's `id`
    # or its `responsibleParty` where no requirement of its kind names that party"
    if named and not any(r["type"] == kind and r["subject"] in named for r in requirements):
        attestation.checked = False
        return attestation
    # Rule 3: "It is about a party the Card is bound to, and one its kind can be about"
    if "entity" in named:
        if not kind_can_be_about(kind, card.get("entityType")):
            attestation.code = "attestation_subject_mismatch"
            return attestation
    elif "responsibleParty" in named:
        if binding.decided_unbound:
            attestation.code = "attestation_subject_mismatch"
            return attestation
        if binding.undecided:
            attestation.code = binding.code
            return attestation
    else:
        attestation.code = "attestation_subject_mismatch"
        return attestation
    # Rule 4: trusted issuers "those the relying party's requirements of its kind name for the party
    # its credential is about"
    parties = set(named)
    trusted = [i for r in requirements if r["type"] == kind and r["subject"] in parties for i in r["issuers"]]
    if not rule4_trusted(credential, trusted):
        attestation.code = "untrusted_issuer"
        return attestation
    try:
        rule5_proof(verifier, credential)
        rule6_window(verifier, credential)
        rule7_status(verifier, credential, keeper=credential.issuer)
    except Refusal as refusal:
        attestation.code = refusal.code
        return attestation
    attestation.verified = True
    return attestation


def _rank(level):
    return LEVELS.index(level)


def _about_requirement_party(attestation, requirement, card):
    if requirement["subject"] == "entity":
        return same_did(attestation.credential.subject_id, card.get("id"))
    return card.get("responsibleParty") is not None and same_did(attestation.credential.subject_id, card["responsibleParty"])


def _from_its_issuers(attestation, requirement):
    issuer = attestation.credential.issuer
    return in_normal_form(issuer) and any(same_did(issuer, i) for i in requirement["issuers"])


def decide_requirement(requirement, attestations, card, binding, for_caller):
    """4.1.2 **Deciding a requirement**: "by the first of these steps that applies"."""
    subject = requirement["subject"]
    kind = requirement["type"]
    rp = card.get("responsibleParty")
    # 1. No party
    if subject == "responsibleParty" and (rp is None or binding.decided_unbound):
        return {"met": False, "code": "attestation_required", "transient": False}
    # 2. Binding not decided
    if subject == "responsibleParty" and binding.undecided:
        return {"met": False, "code": binding.code, "transient": binding.code in TRANSIENT}
    # 3. No possible kind
    names_entity = subject == "entity" or same_did(rp, card.get("id"))
    if names_entity and not kind_can_be_about(kind, card.get("entityType")):
        return {"met": False, "code": "attestation_required", "transient": False}
    minimum = requirement.get("minLevel")
    # 4. Met
    for attestation in attestations:
        if (attestation.kind == kind and attestation.verified and _about_requirement_party(attestation, requirement, card)
                and _from_its_issuers(attestation, requirement)
                and (minimum is None or (attestation.level is not None and _rank(attestation.level) >= _rank(minimum)))):
            return {"met": True, "forCaller": for_caller}
    # 5. Not met: candidates, "as far as its credential could be read"
    candidates = []
    for attestation in attestations:
        if attestation.kind != kind or not attestation.checked or attestation.verified:
            continue
        if attestation.credential is None:          # broke rule 1: could not be read to state any
            candidates.append((attestation, False))
            continue
        if not _about_requirement_party(attestation, requirement, card) or not _from_its_issuers(attestation, requirement):
            continue
        read = True
        if minimum is not None:
            if attestation.level is None:            # not a level the table names: could have
                read = False
            elif _rank(attestation.level) < _rank(minimum):
                continue
        candidates.append((attestation, read))
    chosen = next((a for a, _ in candidates if a.code in TRANSIENT), None)
    chosen = chosen or next((a for a, read in candidates if read), None)
    chosen = chosen or (candidates[0][0] if candidates else None)
    code = chosen.code if chosen is not None else "attestation_required"
    return {"met": False, "code": code, "transient": code in TRANSIENT}


def check_capabilities(verifier, card, trusted):
    """SPEC-ENTITY-CARD 9.2 and 11.1 step 1: a capability is attested by a trusted-issuer
    `CapabilityAttestationCredential` whose `@context` lists the capability context "right after its
    base context", whose subject is the Card's `id` "compared in the normal form of 4.1.2 rule 4",
    whose `capability` is the capability's name, "each as 4.1.2 rules 1 and 4 to 7 read them"."""
    verified = []
    if not CAPABILITY_VERIFIER_INJECTED:
        return verified
    for capability in as_list(card.get("capabilities")):
        if not isinstance(capability, dict):
            continue  # a bare string is L1
        for attestation in as_list(capability.get("attestations")):
            vc = attestation.get("vc") if isinstance(attestation, dict) else None
            credential = rule1_well_formed(vc)
            if credential is None:
                continue
            context = credential.context
            if ("CapabilityAttestationCredential" not in credential.types or len(context) < 2
                    or context[1] != CAPABILITY_CONTEXT or not same_did(credential.subject_id, card.get("id"))
                    or credential.subject.get("capability") != capability.get("name")
                    or not rule4_trusted(credential, trusted)):
                continue
            try:
                rule5_proof(verifier, credential)
                rule6_window(verifier, credential)
                rule7_status(verifier, credential, keeper=credential.issuer)
            except Refusal:
                continue
            verified.append(capability.get("name"))
            break
    return verified


def verify_card(vector_input):
    """SPEC-ENTITY-CARD 11.1: steps 1 to 6, and the report CONFORMANCE.md's `EntityCardReport` shapes.
    Returns (ok, report)."""
    verifier = Verifier(vector_input)
    card = vector_input["card"]
    if isinstance(card, str):
        # The Card's JSON text, read as SPEC-ENTITY-CARD 4.1.2 reads one: of members that share a
        # name, the lexically last (SPEC.md 7.8).
        card = read_json(card)
    requirements = [take_requirement(r) for r in vector_input.get("requireAttestations") or []]
    # 1. Capabilities
    trusted = vector_input.get("trustedIssuers")
    verified_capabilities = check_capabilities(verifier, card, list(DEFAULT_TRUSTED_ISSUERS if trusted is None else trusted))
    # 2. Live proof
    proof_did = caller_proof_did(vector_input.get("callerProof"))
    for_caller = proof_did is not None and same_did(proof_did, card.get("id"))
    # 3. Accountability, 4. Card revocation
    accountability = accountability_check(card, vector_input, verifier.now_ms)
    revocation = card_revocation_check(verifier, card, accountability)
    binding = Binding(card, accountability, revocation)
    # 5. Attestations
    attestations = [check_attestation(verifier, card, entry, requirements, binding)
                    for entry in as_list(card.get("attestations"))]
    decided = [decide_requirement(r, attestations, card, binding, for_caller) for r in requirements]
    # 6. ok, and "the code of the first refusal that is not transient, else of the first, in the
    # order step 3, step 4, then each requirement not met whose `required` is not `false`"
    refusals = []
    if accountability is not None and accountability.refuses:
        refusals.append(accountability.code)
    if revocation is not None and revocation.refuses:
        refusals.append(revocation.code)
    for requirement, decision in zip(requirements, decided):
        if not decision["met"] and requirement.get("required", True) is not False:
            refusals.append(decision["code"])
    ok = not refusals
    report = {
        "attestations": [a.report() for a in attestations],
        "verifiedCapabilities": verified_capabilities,
        "didResolutions": verifier.did_resolutions,
    }
    if requirements:
        report["requiredAttestations"] = decided
    if not ok:
        coded = [code for code in refusals if code is not None]
        not_transient = [code for code in coded if code not in TRANSIENT]
        code = not_transient[0] if not_transient else (coded[0] if coded else None)
        report["code"] = code
        report["transient"] = code in TRANSIENT if code is not None else None
    return ok, report


# ---------------------------------------------------------------------------------------------
# Every code: what the normative suite allows (CONFORMANCE.md, "The normative suite and the
# reference suite").
#
# verify_card above gives the one code the reference gives, by the first rule a credential breaks.
# The order of the rules, of the lettered checks of rule 5 and of a credential's status entries,
# which of several failed candidates a requirement takes, and which of several refusals of one kind
# a Card takes, are the reference's, so the normative suite allows, where more than one check
# fails, the code of any of them. Here each check of 4.1.2 rules 1 to 7 is made on its own, on the
# members it reads as far as they can be read, whatever any other check found, and every code a
# check that fails names is kept, but for two the text says are never the verdict beside another:
# the code of a resolution of the issuer that failed, beside a check that needs no DID document
# (rule 5), and the code of a status list that could not be read, beside an entry no list could
# answer or a set bit (rule 7). What stays normative is kept too: an unmet requirement is
# transient where any candidate could not be decided (Deciding a requirement, step 5), and a
# refused Card, or a responsibleParty whose binding could not be decided, takes a code that is not
# transient where any refusal's is not (11.1 step 6, Subject).
# ---------------------------------------------------------------------------------------------


class _Unread:
    """A member a check reads that the credential states in no form that check can read."""


UNREAD = _Unread()


def _lenient_base64url(segment):
    """A JWT part read as base64url with its padding, and any set bits past its last byte, let
    pass: what a Verifier that does not hold rule 1(d) reads. None for any other text."""
    if not isinstance(segment, str):
        return None
    body = segment.rstrip("=")
    if _B64URL.fullmatch(body) is None or len(body) % 4 == 1:
        return None
    return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))


def _lenient_json_object(data):
    try:
        value = read_json(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _lenient_window(credential, body, proofs, claims):
    """The starts and ends of rule 6 that can be read as dates, whichever of rule 1(e) and (f) the
    credential breaks: its model's members, or every member of both models where its model cannot
    be read, the `expires` of each proof read, and a JWT's numeric `nbf` and `exp`."""
    members = {"2.0": ("validFrom", "validUntil"), "1.1": ("issuanceDate", "expirationDate")}.get(
        credential.model, ("validFrom", "validUntil", "issuanceDate", "expirationDate"))
    starts, ends = [], []
    for name in members:
        instant = rfc3339_ms(body.get(name)) if name in body else None
        if instant is not None:
            (starts if name in ("validFrom", "issuanceDate") else ends).append(instant)
    for read in proofs or []:
        instant = rfc3339_ms(read.get("expires")) if "expires" in read else None
        if instant is not None:
            ends.append(instant)
    for name, bucket in (("nbf", starts), ("exp", ends)):
        value = claims.get(name)
        if is_number(value) and value == value and value not in (float("inf"), float("-inf")):
            bucket.append(value * 1000)
    credential.starts, credential.ends = tuple(starts), tuple(ends)


def _lenient_status_entries(body):
    """Rule 7's entries, each an object, whether or not rule 1(g) holds of the others."""
    if "credentialStatus" not in body:
        return ()
    value = body["credentialStatus"]
    return tuple(entry for entry in (value if isinstance(value, list) else [value]) if isinstance(entry, dict))


def read_leniently(vc):
    """The credential as a check after rule 1 reads it when rule 1 has not refused it: each member
    in the form that check reads, or UNREAD where it is stated in no such form or, for a JWT, where
    its `iss` and `issuer`, or its `sub` and `credentialSubject.id`, name two values, so no check
    could tell which it is. None when nothing of it can be read: neither an object nor a JWT of
    three parts whose header and payload are JSON objects."""
    credential = Credential()
    if isinstance(vc, dict):
        # Rule 1(a): "an object that states none is of neither form", so rule 5 holds it to nothing.
        credential.form = "object" if "proof" in vc else None
        body = vc
        claims = {}
        credential.proof = vc.get("proof")
    elif isinstance(vc, str):
        credential.form = "jwt"
        parts = vc.split(".")
        if len(parts) != 3:
            return None
        decoded = [_lenient_base64url(part) for part in parts]
        if decoded[0] is None or decoded[1] is None:
            return None
        header, claims = _lenient_json_object(decoded[0]), _lenient_json_object(decoded[1])
        if header is None or claims is None:
            return None
        credential.header = header
        credential.signing_input = (parts[0] + "." + parts[1]).encode("ascii")
        credential.signature = decoded[2]
        body = claims["vc"] if isinstance(claims.get("vc"), dict) else claims
    else:
        return None
    credential.body = body
    context = body.get("@context")
    credential.model = {BASE_V2: "2.0", BASE_V1: "1.1"}.get(context[0]) if isinstance(context, list) and context else None
    stated_issuer = issuer_id(body.get("issuer")) if "issuer" in body else None
    issuer = stated_issuer if stated_issuer is not None else claims.get("iss")
    if "iss" in claims and stated_issuer is not None and claims["iss"] != stated_issuer:
        issuer = UNREAD
    credential.issuer = issuer if isinstance(issuer, str) else UNREAD
    subject = _single_subject(body.get("credentialSubject"))
    credential.subject = subject if subject is not None else UNREAD
    subject_id = subject.get("id", claims.get("sub")) if subject is not None else None
    if subject is not None and "id" in subject and "sub" in claims and not same_json(subject["id"], claims["sub"]):
        subject_id = UNREAD
    credential.subject_id = subject_id if isinstance(subject_id, str) else UNREAD
    _lenient_window(credential, body, read_proofs(credential.proof) if credential.form == "object" else None, claims)
    credential.status_entries = _lenient_status_entries(body)
    return credential


def every_proof_code(verifier, credential):
    """Rule 5, every check on its own, as three sets of codes: those of the checks that need no DID
    document, (a) to (e) for each proof read or (f) to (i) for a JWT, whether or not another failed;
    that of (j), the resolution of the issuer, whenever it is a DID; and those of (k) to (m) for
    each proof whose key the document can be asked for, (m) only for a signature of 64 bytes. A
    credential of neither form, an object that states no `proof`, is held to none of them."""
    before, resolution, after = set(), set(), set()
    issuer = credential.issuer
    issuer_read = isinstance(issuer, str)
    keyed = []  # (proof or None for a JWT, the id of the key it names or None, its signature or None)
    if credential.form == "object":
        proofs = read_proofs(credential.proof)
        if not proofs:
            before.add("invalid_proof")  # (a)
        for read in proofs or []:
            if "previousProof" in read:
                before.add("invalid_proof")  # (a)
            if read.get("proofPurpose") != "assertionMethod":
                before.add("key_not_authorized")  # (b)
            method_id = read.get("verificationMethod")
            if issuer_read and not _verification_method_of_issuer(method_id, issuer):
                before.add("key_not_authorized")  # (c)
            value = read.get("proofValue")
            signature = base58btc(value[1:]) if isinstance(value, str) and value.startswith("z") else None
            if signature is None or len(signature) != 64:
                before.add("invalid_proof")  # (d)
                signature = None
            if "created" in read and (rfc3339_ms(read["created"]) is None
                                      or isinstance(read["created"], str) and any(c in read["created"] for c in "tz")):
                before.add("invalid_proof")  # (e)
            if isinstance(method_id, str):
                keyed.append((read, method_id, signature))
    elif credential.form == "jwt":
        header = credential.header
        if header.get("alg") not in ("EdDSA", "Ed25519"):
            before.add("invalid_proof")  # (f)
        if "crit" in header or "b64" in header:
            before.add("invalid_proof")  # (g)
        kid = header.get("kid")
        # Rule 1(c): a `kid` that is not a string is "never a key id rule 5(h) reads".
        kid_read = isinstance(kid, str)
        if kid_read and issuer_read and not (_verification_method_of_issuer(kid, issuer)
                                             or (kid.startswith("#") and _key_fragment(kid[1:]))):
            before.add("key_not_authorized")  # (h)
        signature = credential.signature
        if signature is None or len(signature) != 64:
            before.add("invalid_proof")  # (i)
            signature = None
        if "kid" not in header or kid_read:
            keyed.append((None, kid if kid_read else None, signature))
    else:
        return before, resolution, after
    if not is_did(issuer):
        return before, resolution, after
    try:
        document = verifier.resolve(issuer)  # (j)
    except Refusal as refusal:
        resolution.add(refusal.code)
        return before, resolution, after
    for read, method_id, signature in keyed:
        try:
            if read is not None:
                key = assertion_method_key(document, issuer, method_id)  # (k), (l)
            else:
                method_id = _absolute(issuer, method_id) if method_id is not None else first_assertion_method_id(document, issuer)
                key = assertion_method_key(document, issuer, method_id)  # (k), (l)
        except Refusal as refusal:
            after.add(refusal.code)
            continue
        if signature is None:
            continue
        if read is not None:
            verifies = eddsa_jcs_2022_verifies(credential.body, read, key, signature)
        else:
            verifies = ed25519_verify(key, credential.signing_input, signature)
        if not verifies:
            after.add("invalid_proof")  # (m)
    return before, resolution, after


def every_window_code(verifier, credential):
    """Rule 6, which gives one code for a window: `attestation_expired` for a clock past its end,
    whether or not it is also before its start."""
    try:
        rule6_window(verifier, credential)
    except Refusal as refusal:
        return {refusal.code}
    return set()


def every_status_code(verifier, credential):
    """Rule 7, each entry on its own: (b) and (c) of each, and, for each a checker can read, the
    code of its list or its bit. Two of the rule's sentences give a reason a code of an entry whose
    list could not be read, or whose index is past its list's end, is not the verdict: an entry
    no list could answer (c) makes the credential `attestation_malformed` "whether or not any list
    can be read ... never the code of a list that could not be read", and "the first set bit is the
    verdict, though an entry before it could not be read: ... asking again cannot change that". So
    those codes are allowed only where no entry fails (c) and no bit is set. Of the rest, which
    entry decides is the order the reference takes them in."""
    checker, unreadable, bits, unread = set(), set(), set(), set()
    for entry in credential.status_entries:
        purpose = entry.get("statusPurpose")
        bitstring = lists_type(entry.get("type"), BSL_ENTRY)
        if bitstring and purpose in ("refresh", "message"):
            continue
        if verifier.status_lists is None or not bitstring or purpose not in READ_PURPOSES:
            checker.add("configuration_error")  # (b)
            continue
        try:
            _readable_entry(entry)  # (c)
        except Refusal as refusal:
            unreadable.add(refusal.code)
            continue
        if not isinstance(credential.issuer, str):
            continue
        try:
            if read_status_entry(verifier, entry, credential.issuer, id_may_be_absent=True):  # (d)
                bits.add("attestation_revoked" if purpose == "revocation" else "attestation_suspended")  # (e)
        except Refusal as refusal:
            unread.add(refusal.code)
    if unreadable or bits:
        return checker | unreadable | bits
    return checker | unread


def binding_codes(binding, accountability, revocation):
    """**Subject**: the codes a credential about an undecided `responsibleParty` may take. Of the
    checks that could not decide, one whose code is not transient decides it; which of two such,
    the accountability check's first, is the reference's."""
    undecided = [c.code for c in (accountability, revocation) if c is not None and c.could_not_decide]
    not_transient = {code for code in undecided if code not in TRANSIENT}
    return not_transient or set(undecided)


def every_attestation_code(verifier, card, entry, requirements, binding, bound_codes):
    """4.1.2 **Not checked**, then every check of rules 1 to 7 on its own. The Attestation, its
    `codes` the set of every code the normative suite allows it, empty when it verified.

    Rules 1 to 4 and rule 5 (a) to (i) need no DID document, and rule 5 says why the code of a
    resolution of the issuer that failed is never the verdict where one of them fails: "so a proof
    that cannot verify is never refused with the code of a resolution that failed". So that code
    is allowed only where none of them fails; whether the Verifier resolved the issuer at all is
    the reference's (`didResolutions`)."""
    kind = entry.get("type") if isinstance(entry, dict) else None
    attestation = Attestation(kind)
    attestation.codes = set()
    if not attestation.recognized or not any(r["type"] == kind for r in requirements):
        return attestation
    vc = entry.get("vc")
    strict = rule1_well_formed(vc)
    kept = strict is not None and rule2_kind(strict, kind)
    if kept:
        named = parties_named(strict, card)
        if named and not any(r["type"] == kind and r["subject"] in named for r in requirements):
            return attestation
    attestation.checked = True
    attestation.credential = strict
    codes = attestation.codes
    before = set()
    if not kept:
        before.add("attestation_malformed")  # rules 1 and 2 give one code
    credential = strict if strict is not None else read_leniently(vc)
    if credential is None:
        codes.update(before)
        return attestation
    # Rule 3, where the subject can be read as a string to compare.
    if credential.subject_id is not UNREAD:
        named = parties_named(credential, card)
        if "entity" in named:
            if not kind_can_be_about(kind, card.get("entityType")):
                before.add("attestation_subject_mismatch")
        elif "responsibleParty" in named:
            if binding.decided_unbound:
                before.add("attestation_subject_mismatch")
            elif binding.undecided:
                before.update(bound_codes)
        else:
            before.add("attestation_subject_mismatch")
        # Rule 4: the issuers the requirements of its kind name for the party it is about, none
        # for a credential about no party the Card is bound to.
        if credential.issuer is not UNREAD:
            trusted = [i for r in requirements if r["type"] == kind and r["subject"] in named for i in r["issuers"]]
            if not rule4_trusted(credential, trusted):
                before.add("untrusted_issuer")
    unresolved, resolution, resolved = every_proof_code(verifier, credential)
    before |= unresolved
    codes.update(before)
    if not before:
        codes.update(resolution)
    codes.update(resolved)
    codes.update(every_window_code(verifier, credential))
    codes.update(every_status_code(verifier, credential))
    attestation.verified = not codes
    return attestation


def requirement_codes(candidates):
    """**Deciding a requirement** step 5, its candidates each with its set of codes: transient where
    any candidate could not be decided (normative), so a code that is not transient only where
    every candidate may have one; which candidate's code, the reference's."""
    if not candidates:
        return {"attestation_required"}
    transient = {code for codes in candidates for code in codes if code in TRANSIENT}
    if all(any(code not in TRANSIENT for code in codes) for codes in candidates):
        transient |= {code for codes in candidates for code in codes if code not in TRANSIENT}
    return transient


def card_codes(refusals):
    """11.1 step 6, its refusals each with its set of codes: a code that is not transient where any
    refusal may have one, and a transient code only where every refusal may have one; which
    refusal's code, the reference's."""
    not_transient = {code for codes in refusals for code in codes if code not in TRANSIENT}
    if all(any(code in TRANSIENT for code in codes) for codes in refusals):
        not_transient |= {code for codes in refusals for code in codes if code in TRANSIENT}
    return not_transient


def every_requirement_code(requirement, attestations, card, binding, bound_codes, for_caller):
    """**Deciding a requirement**, its steps as decide_requirement makes them, each code a set: step
    2 the codes **Subject** allows, and step 5 those requirement_codes allows its candidates."""
    subject, kind = requirement["subject"], requirement["type"]
    rp = card.get("responsibleParty")
    if subject == "responsibleParty" and (rp is None or binding.decided_unbound):
        return {"met": False, "codes": {"attestation_required"}}             # 1
    if subject == "responsibleParty" and binding.undecided:
        return {"met": False, "codes": set(bound_codes)}                      # 2
    names_entity = subject == "entity" or same_did(rp, card.get("id"))
    if names_entity and not kind_can_be_about(kind, card.get("entityType")):
        return {"met": False, "codes": {"attestation_required"}}             # 3
    decision = decide_requirement(requirement, attestations, card, binding, for_caller)
    if decision["met"]:
        return decision                                                       # 4
    return {"met": False, "codes": requirement_codes([a.codes for a in _candidates(requirement, attestations, card)])}


def every_card_code(vector_input):
    """11.1 with every check of 4.1.2 on its own: the outcome and a report as verify_card gives
    one, with `codes`, the sorted list of the codes the normative suite allows, in place of each
    `code`. Raises ValueError for a Card whose own revocation entry the checker cannot read
    (11.1 step 4): a Verifier that read its list too could find a second code, and the binding of
    the Card's party would turn on which it found first, so no vector of the normative suite holds
    one."""
    verifier = Verifier(vector_input)
    card = vector_input["card"]
    if isinstance(card, str):
        card = read_json(card)
    requirements = [take_requirement(r) for r in vector_input.get("requireAttestations") or []]
    trusted = vector_input.get("trustedIssuers")
    verified_capabilities = check_capabilities(verifier, card, list(DEFAULT_TRUSTED_ISSUERS if trusted is None else trusted))
    proof_did = caller_proof_did(vector_input.get("callerProof"))
    for_caller = proof_did is not None and same_did(proof_did, card.get("id"))
    accountability = accountability_check(card, vector_input, verifier.now_ms)
    revocation = card_revocation_check(verifier, card, accountability)
    if revocation is not None and revocation.code == CARD_UNREADABLE_ENTRY_CODE and isinstance(card.get("revocation"), dict):
        try:
            _readable_entry(card["revocation"])
        except Refusal:
            raise ValueError("the Card states a revocation entry the checker cannot read") from None
    binding = Binding(card, accountability, revocation)
    bound = binding_codes(binding, accountability, revocation)
    attestations = [every_attestation_code(verifier, card, entry, requirements, binding, bound)
                    for entry in as_list(card.get("attestations"))]
    decided = [every_requirement_code(r, attestations, card, binding, bound, for_caller) for r in requirements]
    refusals = []
    if accountability is not None and accountability.refuses:
        refusals.append({accountability.code})
    if revocation is not None and revocation.refuses:
        refusals.append({revocation.code})
    for requirement, decision in zip(requirements, decided):
        if not decision["met"] and requirement.get("required", True) is not False:
            refusals.append(decision["codes"])
    ok = not refusals
    report = {
        "attestations": [dict(a.report(), **({"codes": sorted(a.codes)} if a.codes else {})) for a in attestations],
        "verifiedCapabilities": verified_capabilities,
    }
    if requirements:
        report["requiredAttestations"] = [d if d["met"] else {"met": False, "codes": sorted(d["codes"])} for d in decided]
    if not ok:
        report["codes"] = sorted(card_codes(refusals))
    return ok, report


def _candidates(requirement, attestations, card):
    """**Deciding a requirement** step 5's candidates, as decide_requirement reads them."""
    kind, minimum = requirement["type"], requirement.get("minLevel")
    candidates = []
    for attestation in attestations:
        if attestation.kind != kind or not attestation.checked or attestation.verified:
            continue
        if attestation.credential is None:
            candidates.append(attestation)
            continue
        if not _about_requirement_party(attestation, requirement, card) or not _from_its_issuers(attestation, requirement):
            continue
        if minimum is not None and attestation.level is not None and _rank(attestation.level) < _rank(minimum):
            continue
        candidates.append(attestation)
    return candidates


# ---------------------------------------------------------------------------------------------
# Comparison with the vectors.
# ---------------------------------------------------------------------------------------------


def compare(vector, ok, report, expected=None):
    """Each field `expected`, by default the vector's `expectedReport`, gives, as CONFORMANCE.md's
    runner holds it: the outcome; each attestation's `recognized`, `checked`, `verified` and `code`
    (absent meaning none) and its `transient` where given; `code` always; `transient`,
    `requiredAttestations`, `verifiedCapabilities` and `didResolutions` where given. Each code is
    the one verify_card gives, the reference's."""
    found = []
    vid = vector["id"]
    expected = vector["expectedReport"] if expected is None else expected

    def differ(field, want, got):
        if want != got:
            found.append("{}: {} expected {}, computed {}".format(vid, field, _show(want), _show(got)))

    differ("outcome", vector["expected"], "pass" if ok else "fail")
    want_attestations = expected.get("attestations", [])
    got_attestations = report["attestations"]
    if len(want_attestations) != len(got_attestations):
        differ("attestations.length", len(want_attestations), len(got_attestations))
    for place, (want, got) in enumerate(zip(want_attestations, got_attestations)):
        for name in ("recognized", "checked", "verified"):
            differ("attestations[{}].{}".format(place, name), want.get(name), got.get(name))
        differ("attestations[{}].code".format(place), want.get("code"), got.get("code"))
        if "transient" in want:
            differ("attestations[{}].transient".format(place), want["transient"], got.get("transient"))
    if "requiredAttestations" in expected:
        want_all, got_all = expected["requiredAttestations"], report.get("requiredAttestations", [])
        if len(want_all) != len(got_all):
            differ("requiredAttestations.length", len(want_all), len(got_all))
        for place, (want, got) in enumerate(zip(want_all, got_all)):
            for name in ("met", "forCaller", "code", "transient"):
                if name in want or name in got:
                    differ("requiredAttestations[{}].{}".format(place, name), want.get(name), got.get(name))
    differ("code", expected.get("code"), report.get("code"))
    if "transient" in expected:
        differ("transient", expected["transient"], report.get("transient"))
    if "verifiedCapabilities" in expected:
        differ("verifiedCapabilities", expected["verifiedCapabilities"], report["verifiedCapabilities"])
    if "didResolutions" in expected:
        differ("didResolutions", expected["didResolutions"], report["didResolutions"])
    return found


def _allowed(code):
    """A code a vector of the normative suite gives, one code or a list, as the sorted list of the
    codes it allows; None for none."""
    if code is None:
        return None
    return sorted(code) if isinstance(code, list) else [code]


def _transient_of(codes):
    """Whether the codes `codes` allows are transient: True or False where they agree, None where
    they do not, so a vector gives no `transient` beside them."""
    kinds = {code in TRANSIENT for code in codes}
    return kinds.pop() if len(kinds) == 1 else None


def compare_normative(vector, ok, report):
    """Each field of the vector's `expectedReport`, a vector of the normative suite, held to
    every_card_code's report of its Card: the outcome; each attestation's `recognized`, `checked`
    and `verified`; each code the vector gives, as the set of the codes it allows, equal to the set
    every_card_code derives from the rules, so a vector that allows a code the rules do not, or
    leaves out one they do, is a mismatch; each `transient` given, equal to what those codes agree
    in, and none given beside codes that do not; and no `didResolutions`, which only the reference
    suite gives."""
    found = []
    vid = vector["id"]
    expected = vector["expectedReport"]

    def differ(field, want, got):
        if want != got:
            found.append("{}: {} expected {}, computed {}".format(vid, field, _show(want), _show(got)))

    def differ_codes(field, want, got_codes):
        allowed = _allowed(want.get("code"))
        differ(field + ".code", None if allowed is None else ", ".join(allowed),
               None if not got_codes else ", ".join(got_codes))
        if got_codes:
            differ(field + ".transient", want.get("transient"), _transient_of(got_codes))

    differ("outcome", vector["expected"], "pass" if ok else "fail")
    want_attestations = expected.get("attestations", [])
    got_attestations = report["attestations"]
    if len(want_attestations) != len(got_attestations):
        differ("attestations.length", len(want_attestations), len(got_attestations))
    for place, (want, got) in enumerate(zip(want_attestations, got_attestations)):
        for name in ("recognized", "checked", "verified"):
            differ("attestations[{}].{}".format(place, name), want.get(name), got.get(name))
        differ_codes("attestations[{}]".format(place), want, got.get("codes"))
    if "requiredAttestations" in expected:
        want_all, got_all = expected["requiredAttestations"], report.get("requiredAttestations", [])
        if len(want_all) != len(got_all):
            differ("requiredAttestations.length", len(want_all), len(got_all))
        for place, (want, got) in enumerate(zip(want_all, got_all)):
            field = "requiredAttestations[{}]".format(place)
            differ(field + ".met", want.get("met"), got.get("met"))
            if got.get("met"):
                differ(field + ".forCaller", want.get("forCaller"), got.get("forCaller"))
            else:
                differ_codes(field, want, got.get("codes"))
    differ_codes("Card", expected, report.get("codes"))
    if "verifiedCapabilities" in expected:
        differ("verifiedCapabilities", expected["verifiedCapabilities"], report["verifiedCapabilities"])
    if "didResolutions" in expected:
        found.append("{}: didResolutions stated, which only the reference suite states".format(vid))
    return found


def _show(value):
    if value is None:
        return "(none)"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def mismatches(vector_file, verbose=False):
    """One line per field of each vector's `expected` and outcome that this checker derives
    otherwise, `<vector id>: <field> expected X, computed Y`; empty when every vector matches. Each
    code is held exactly to the reference's, as the reference suite holds it: to the vector's
    `referenceReport` where the reference suite gives one, else to its `expectedReport`."""
    found = []
    for vector in vector_file["vectors"]:
        try:
            ok, report = verify_card(vector["input"])
        except TypeError as error:
            found.append("{}: requirement refused: {}".format(vector["id"], error))
            continue
        if verbose:
            print("{} {} {}".format(vector["id"], "ok" if ok else "refused", report))
        found.extend(compare(vector, ok, report, vector.get("referenceReport")))
    return found


def normative_mismatches(vector_file, verbose=False):
    """As mismatches, for a file of the normative suite: each vector held by compare_normative to
    the codes every_card_code derives from the rules."""
    found = []
    for vector in vector_file["vectors"]:
        try:
            ok, report = every_card_code(vector["input"])
        except (TypeError, ValueError) as error:
            found.append("{}: {}".format(vector["id"], error))
            continue
        if verbose:
            print("{} {} {}".format(vector["id"], "ok" if ok else "refused", report))
        found.extend(compare_normative(vector, ok, report))
    return found


def _holds_a_choice(report):
    """Whether every_card_code's report leaves the Verifier more than one code anywhere."""
    lists = [a.get("codes", []) for a in report["attestations"]]
    lists += [r.get("codes", []) for r in report.get("requiredAttestations", []) if not r.get("met")]
    lists.append(report.get("codes", []))
    return any(len(codes) > 1 for codes in lists)


def reference_only_mismatches(reference_file):
    """Each vector the reference suite holds whole that holds no choice the specification leaves
    the Verifier: every_card_code allows each attestation, requirement and the Card one code, so the
    normative suite could hold it. A Card whose own revocation entry the checker cannot read leaves
    one (every_card_code)."""
    found = []
    for vector in reference_file["vectors"]:
        try:
            _, report = every_card_code(vector["input"])
        except ValueError:
            continue
        if not _holds_a_choice(report):
            found.append("{}: the rules allow one code everywhere, so the normative suite holds it".format(vector["id"]))
    return found


def with_reference(vector_file, reference_file):
    """The vectors of `vector_file`, a file of the normative suite, each that `reference_file`
    reports on given that report as its `referenceReport`, then the vectors `reference_file` holds
    whole: the reference suite, as the runner's loadReferenceVectors gives it."""
    reports = {entry["id"]: entry["referenceReport"] for entry in reference_file["reports"]}
    ids = {vector["id"] for vector in vector_file["vectors"]}
    unknown = sorted(set(reports) - ids)
    if unknown:
        raise ValueError("the reference file reports on vectors the vector file does not hold: " + ", ".join(unknown))
    vectors = [dict(vector, referenceReport=reports[vector["id"]]) if vector["id"] in reports else vector
               for vector in vector_file["vectors"]]
    return dict(vector_file, vectors=vectors + list(reference_file["vectors"]))


REFERENCE_FILE = HERE / "reference" / "entity-card-attestation.json"


def main(argv=None):
    global CLOCK_TOLERANCE_SECONDS
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--vectors", help="the vector file, by default the normative suite's entity-card-attestation.json")
    parser.add_argument("--reference", action="store_true",
                        help="hold each code to the reference's (the reference suite), not to the codes the normative suite allows")
    parser.add_argument("--tolerance", type=int, default=CLOCK_TOLERANCE_SECONDS,
                        help="clock tolerance in seconds, 0 to 600 (rule 6, SPEC.md 6.6)")
    parser.add_argument("--verbose", action="store_true", help="print each vector's computed report")
    args = parser.parse_args(argv)
    if not 0 <= args.tolerance <= 600:
        parser.error("the tolerance is no more than 600 seconds")
    CLOCK_TOLERANCE_SECONDS = args.tolerance
    started = time.perf_counter()
    path = Path(args.vectors) if args.vectors else HERE / "vectors" / "entity-card-attestation.json"
    vector_file = read_json(path.read_text(encoding="utf-8"))
    # The reference suite's file overlays the bundled vector file only; another file is read alone.
    reference_file = read_json(REFERENCE_FILE.read_text(encoding="utf-8")) if not args.vectors else None
    if args.reference:
        if reference_file is not None:
            vector_file = with_reference(vector_file, reference_file)
        found = mismatches(vector_file, args.verbose)
        suite = "reference suite"
    else:
        found = normative_mismatches(vector_file, args.verbose)
        if reference_file is not None:
            found.extend(reference_only_mismatches(reference_file))
        suite = "normative suite"
    vectors = vector_file["vectors"]
    for line in found:
        print(line)
    differing = {line.split(":", 1)[0] for line in found}
    elapsed = time.perf_counter() - started
    print("{} of {} vectors match ({}, {:.2f} s, tolerance {} s)".format(
        len(vectors) - len(differing & {vector["id"] for vector in vectors}), len(vectors), suite, elapsed, CLOCK_TOLERANCE_SECONDS))
    if found:
        print("RESULT: FAIL ({} mismatches)".format(len(found)))
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
