"""A did:webvh DID resolved from its log, as SPEC-ENTITY-CARD.md 5.5 has a verifier resolve one.

did:webvh v1.0 writes a log, `did.jsonl`, one JSON entry per line. This reads one as 5.5 says,
with the standard library alone and none of the reference implementation's code:

    - the first entry hashes to the SCID the DID names: the entry with `{SCID}` written for the
      SCID wherever it appears, and `{SCID}` as its versionId, as JCS, SHA-256, multihash and
      base58btc;
    - each entry hashes to its versionId: the entry without its proof, its versionId the one
      before it (the SCID for the first), the number before the `-` its place in the log;
    - each entry's eddsa-jcs-2022 proof verifies under a did:key that is an update key in force:
      the keys the entry before it left, or, under pre-rotation, the keys the entry names, each
      of which must hash to one the entry before it committed to;
    - an entry under pre-rotation states its own `nextKeyHashes`, an empty one to end it;
    - each versionTime is a UTC date-time later than the one before;
    - no entry follows a deactivation;
    - a witness threshold an entry is under is met by the approvals of the witness file, a
      witness approving an entry approving every entry before it too.

A log that fails any check refuses the DID. The DID then resolves to the entry in force when the
evidence was signed, where the verifier gives that time, or to the last; a deactivated entry
resolves to nothing. A verifier that requires witnesses refuses a DID whose entry in force names
none, and one that has read the log before refuses a log that ends before the last version of
the log it read, or holds another entry at it. The log read before need only pass the checks of
the method: a log whose last entry deactivates the DID is a version seen, so the log from before
it is refused, and a deactivation, once seen, is never rolled back.

`resolve` gives the document, or the reason for none, as one word, so that a check can hold each
negative vector to the reason it was made for, and no other.

The DID's location is not compared with each entry's, since no vector moves a DID: the check
`portable` governs is the reference's alone.
"""

import hashlib
from datetime import datetime, timedelta, timezone

from base64url import strict_base64url_bytes
from ed25519 import ed25519_verify
from strict_json import jcs, read_json

_BASE58BTC = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_METHOD = "did:webvh:1.0"
_SCID = "{SCID}"


class Refused(Exception):
    """The log refuses the DID, for the reason its one word names."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _base58btc(data: bytes) -> str:
    value = int.from_bytes(data, "big")
    text = ""
    while value:
        value, digit = divmod(value, 58)
        text = _BASE58BTC[digit] + text
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + text


def _base58btc_bytes(text: str) -> bytes:
    value = 0
    for character in text:
        index = _BASE58BTC.find(character)
        if index < 0:
            raise Refused("proof")
        value = value * 58 + index
    body = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
    return b"\0" * (len(text) - len(text.lstrip("1"))) + body


def _hash(value) -> str:
    """The base58btc SHA-256 multihash of the JCS of `value`, as did:webvh hashes an entry."""
    return _base58btc(b"\x12\x20" + hashlib.sha256(jcs(value)).digest())


def _next_key_hash(multikey: str) -> str:
    return _base58btc(b"\x12\x20" + hashlib.sha256(multikey.encode("utf-8")).digest())


def _replaced(value, old: str, new: str):
    if isinstance(value, str):
        return value.replace(old, new)
    if isinstance(value, list):
        return [_replaced(item, old, new) for item in value]
    if isinstance(value, dict):
        return {key: _replaced(item, old, new) for key, item in value.items()}
    return value


def _time(text) -> datetime:
    if not isinstance(text, str) or not (text.endswith("Z") or text.endswith("+00:00")):
        raise Refused("version-time")
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise Refused("version-time") from None


def _ed25519_multikey(multikey: str) -> bytes:
    raw = _base58btc_bytes(multikey[1:]) if multikey.startswith("z") else b""
    if len(raw) != 34 or raw[:2] != b"\xed\x01":
        raise Refused("proof")
    return raw[2:]


def _signed(proof: dict, document) -> bool:
    """Whether the eddsa-jcs-2022 `proof` of its did:key verifies over `document`."""
    if (proof.get("type") != "DataIntegrityProof" or proof.get("cryptosuite") != "eddsa-jcs-2022"
            or proof.get("proofPurpose") != "assertionMethod"):
        return False
    options = {key: value for key, value in proof.items() if key != "proofValue"}
    data = hashlib.sha256(jcs(options)).digest() + hashlib.sha256(jcs(document)).digest()
    signature = proof.get("proofValue", "")
    try:
        key = _ed25519_multikey(_did_key_of(proof)[1])
        raw = _base58btc_bytes(signature[1:]) if signature.startswith("z") else b""
    except Refused:
        return False
    return len(raw) == 64 and ed25519_verify(key, data, raw)


def _did_key_of(proof: dict):
    """The did:key DID and the Multikey a proof's verificationMethod names, `did:key:{mk}#{mk}`."""
    method = proof.get("verificationMethod", "")
    did, _, fragment = method.partition("#")
    if not did.startswith("did:key:") or fragment != did[len("did:key:"):]:
        raise Refused("update-key")
    return did, fragment


MAX_ENTRIES = 1000
"""The most entries a log may hold (SPEC.md 4.4.2): a longer one is refused before any entry is checked."""


def _entries(text: str) -> list:
    """The entries of the log `text`, one to each line, as didwebvh-ts reads them: a blank line is no JSON, and refuses the log."""
    lines = text.strip().split("\n")
    if len(lines) > MAX_ENTRIES:
        raise Refused("too-long")
    try:
        entries = [read_json(line) for line in lines]
    except ValueError:
        raise Refused("malformed") from None
    if not entries or not all(isinstance(entry, dict) for entry in entries):
        raise Refused("malformed")
    return entries


def _active(witness) -> bool:
    return isinstance(witness, dict) and bool(witness.get("witnesses")) and (witness.get("threshold") or 0) > 0


def verify_log(did: str, text: str):
    """The entries of `did`'s log once every check holds, each with the parameters in force after it."""
    scid = did.split(":")[2] if did.startswith("did:webvh:") and did.count(":") >= 3 else ""
    entries = _entries(text)
    if entries[0].get("parameters", {}).get("method") != _METHOD:
        raise Refused("malformed")
    states = []
    update_keys, next_hashes, witness, deactivated, previous_time = [], [], {}, False, None
    for number, entry in enumerate(entries, start=1):
        if deactivated:
            raise Refused("deactivated-then-updated")
        version, _, entry_hash = str(entry.get("versionId", "")).partition("-")
        if version != str(number) or not entry_hash or "-" in entry_hash:
            raise Refused("hash-chain")
        when = _time(entry.get("versionTime"))
        if previous_time is not None and when <= previous_time:
            raise Refused("version-time")
        if when > datetime.now(timezone.utc) + timedelta(minutes=5):
            raise Refused("version-time")
        previous_time = when
        parameters = entry.get("parameters", {})
        unsigned = {key: value for key, value in entry.items() if key != "proof"}
        if number == 1:
            if parameters.get("scid") != scid:
                raise Refused("scid")
            template = {"versionId": _SCID, "versionTime": entry["versionTime"],
                        "parameters": _replaced(parameters, scid, _SCID), "state": _replaced(entry.get("state"), scid, _SCID)}
            if _hash(template) != scid:
                raise Refused("scid")
            if _hash({**unsigned, "versionId": scid}) != entry_hash:
                raise Refused("hash-chain")
            keys = parameters.get("updateKeys", [])
        else:
            if "scid" in parameters:
                raise Refused("scid")
            if _hash({**unsigned, "versionId": entries[number - 2]["versionId"]}) != entry_hash:
                raise Refused("hash-chain")
            keys = parameters.get("updateKeys", []) if next_hashes else update_keys
        state = entry.get("state")
        if not isinstance(state, dict) or str(state.get("id", "")).split(":")[2:3] != [scid]:
            raise Refused("scid")
        proofs = entry.get("proof") or []
        if not proofs:
            raise Refused("proof")
        for proof in proofs:
            if _did_key_of(proof)[1] not in keys:
                raise Refused("update-key")
            if not _signed(proof, unsigned):
                raise Refused("proof")
        if number > 1 and next_hashes:
            if "nextKeyHashes" not in parameters:
                raise Refused("prerotation")
            if any(_next_key_hash(key) not in next_hashes for key in parameters.get("updateKeys", [])):
                raise Refused("prerotation")
        if number == 1 or "updateKeys" in parameters:
            update_keys = parameters.get("updateKeys") or []
        if number == 1 or "nextKeyHashes" in parameters:
            next_hashes = parameters.get("nextKeyHashes") or []
        previous_witness = witness
        if "witness" in parameters:
            witness = parameters.get("witness") or {}
        required = previous_witness if _active(previous_witness) else (witness if "witness" in parameters and _active(witness) else None)
        deactivated = parameters.get("deactivated") is True
        states.append({"entry": entry, "time": when, "witness": witness, "deactivated": deactivated, "required": required})
    return states


def _approvals(states: list, witness_file) -> None:
    """Refuse unless every entry under a witness threshold has as many approvals as it requires."""
    required = [(number, state["required"]) for number, state in enumerate(states, start=1) if state["required"]]
    if not required:
        return
    if not isinstance(witness_file, list):
        raise Refused("unavailable")
    placed = {state["entry"]["versionId"]: number for number, state in enumerate(states, start=1)}
    for number, rule in required:
        members = {item["id"] for item in rule.get("witnesses", []) if isinstance(item, dict)}
        approved = set()
        for approval in witness_file:
            at = placed.get(approval.get("versionId")) if isinstance(approval, dict) else None
            if at is None or at < number:
                continue
            for proof in approval.get("proof", []):
                try:
                    witness_did = _did_key_of(proof)[0]
                except Refused:
                    continue
                if witness_did in members and witness_did not in approved and _signed(proof, {"versionId": approval["versionId"]}):
                    approved.add(witness_did)
        if len(approved) < rule.get("threshold", 0):
            raise Refused("witness")


def resolve(did: str, log, witness_file=None, signed_at=None, require_witnesses=False, previous_log=None):
    """(document, None) for the document `did` resolves to from `log`, or (None, reason)."""
    try:
        if previous_log is not None:
            seen = [state["entry"]["versionId"] for state in verify_log(did, previous_log)]
        if not isinstance(log, str):
            raise Refused("unavailable")
        states = verify_log(did, log)
        _approvals(states, witness_file)
        if previous_log is not None:
            ids = [state["entry"]["versionId"] for state in states]
            if len(ids) < len(seen):
                raise Refused("rollback")
            if ids[:len(seen)] != seen:
                raise Refused("fork")
        if signed_at is None:
            in_force = states[-1]
        else:
            when = _time(signed_at)
            earlier = [state for state in states if state["time"] <= when]
            if not earlier:
                raise Refused("not-in-force")
            in_force = earlier[-1]
        if in_force["deactivated"]:
            raise Refused("deactivated")
        if require_witnesses and not _active(in_force["witness"]):
            raise Refused("no-witnesses")
        document = in_force["entry"]["state"]
        if document.get("id") != did:
            raise Refused("document")
        return document, None
    except Refused as refused:
        return None, refused.reason


def _assertion_methods(document: dict) -> list:
    """The methods `document` lists under `assertionMethod` that its own DID controls, each with its absolute id."""
    did = document.get("id", "")
    absolute = lambda ref: did + ref if ref.startswith("#") else ref  # noqa: E731
    methods = {absolute(method.get("id", "")): method for method in document.get("verificationMethod", [])
               if isinstance(method, dict)}
    listed = []
    for entry in document.get("assertionMethod", []):
        method = methods.get(absolute(entry)) if isinstance(entry, str) else entry
        if isinstance(method, dict) and method.get("controller") == did:
            listed.append((absolute(method.get("id", "")), method))
    return listed


def lists_assertion_key(document: dict, key: str) -> bool:
    """Whether `document` lists the Multikey `key` under `assertionMethod`, by reference or embedded."""
    return any(method.get("publicKeyMultibase") == key for _, method in _assertion_methods(document))


def issued_by_log(credential: dict, did_logs: dict) -> str:
    """`verified` for a delegation whose did:webvh issuer resolves from its log in `did_logs`, and
    lists under `assertionMethod` the key its Ed25519Signature2020 proof names, which made that proof
    over the JCS of the credential without it (SPEC.md 6.2); else the reason for none. The rest of
    the chain's rules are not read here: the vectors that use it differ in their issuer alone."""
    issuer = credential.get("issuer")
    issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
    document, reason = resolve(issuer, did_logs.get(issuer))
    if document is None:
        return reason
    proof = credential.get("proof", {})
    named = [method for method_id, method in _assertion_methods(document) if method_id == proof.get("verificationMethod")]
    if len(named) != 1:
        return "key"
    try:
        key = _ed25519_multikey(named[0].get("publicKeyMultibase", ""))
        signature = strict_base64url_bytes(proof.get("proofValue", ""))
    except (Refused, ValueError):
        return "proof"
    unsigned = {name: value for name, value in credential.items() if name != "proof"}
    return "verified" if ed25519_verify(key, jcs(unsigned), signature) else "proof"


def verdict(vector_input: dict) -> str:
    """`resolved` for a vector whose DID resolves to a document listing its key, else the reason."""
    document, reason = resolve(vector_input["did"], vector_input.get("log"), vector_input.get("witness"),
                               vector_input.get("signedAt"), vector_input.get("requireWitnesses", False),
                               vector_input.get("previousLog"))
    if document is None:
        return reason
    return "resolved" if lists_assertion_key(document, vector_input["key"]) else "key"
