#!/usr/bin/env node
/**
 * Deterministic generator for `conformance/vectors/entity-card-attestation.json` (suite 1.17.0):
 * the attestation rules of SPEC-ENTITY-CARD.md §4.1.2, one vector for each case of its **Checks**
 * and of **Deciding a requirement**, and the capability context of §9.2. It writes the reference
 * suite's `conformance/reference/entity-card-attestation.json` beside it, which is not normative:
 * each vector is made with the report the reference gives, and the normative file holds a Card
 * only to what the specification requires of its report ({@link Split}), the reference file to
 * the rest.
 *
 * Every credential, JWT and status list here is signed by this file, with `node:crypto` and
 * `json-canonicalize`, never by the package under test, by did:key parties whose TEST-ONLY keys are
 * the SHA-256 of fixed labels ({@link fixedParty}), at fixed times around {@link T0_MS}. Ed25519
 * signs deterministically, and each status list is compressed by the fixed DEFLATE encoder below,
 * not by a zlib whose output may change between versions, so re-running writes the same bytes. No
 * issuer is resolved over a network: each is a did:key, or a DID a verifier refuses before it
 * would resolve it.
 *
 *   run:  tsx conformance/card-attestation-vectors.ts   (pnpm run conformance:generate:card-attestation)
 */

import { createHash, createPrivateKey, sign, type KeyObject } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { canonicalize } from 'json-canonicalize';
import { buildCardProof, ed25519SignerFromJwk, KYA_OS_CARD_PROOF_META_KEY, type Ed25519PrivateJwk } from '../src/card/index.js';
import { base58Decode, base58Encode } from '../src/utils/base58.js';
import { AGENT_A, AUDIENCE, DELEGATION_CHAIN, ENTITY_DID, ENTITY_KEY, KID, NONCE, OWNER, REQUEST, RESOURCE, T0_MS } from './card-fixtures.js';
import { fixedParty, type KeyedParty } from './crypto-kit.js';
import type {
  CardProofInput,
  ConformanceVector,
  EntityCardAccountabilityInput,
  EntityCardAttestationReport,
  EntityCardExpectation,
  EntityCardInput,
  EntityCardRequirement,
  EntityCardRequirementReport,
  ExpectedCode,
  ReferenceFile,
  VectorFile,
} from './types.js';
import { TRANSIENT_CODES } from './runner.js';
import { SUITE_VERSION, writeReferenceFile, writeVectorFile } from './vector-files.js';

/** The file this generator writes. */
export const CARD_ATTESTATION_VECTOR_FILE = 'entity-card-attestation.json';

// ── Contexts and kinds, as SPEC-ENTITY-CARD.md §4.1.2, §9.2 and §14.3 name them ─────────────────
const VC_V2 = 'https://www.w3.org/ns/credentials/v2';
const VC_V1 = 'https://www.w3.org/2018/credentials/v1';
const ATTESTATION_CONTEXT = 'https://kya-os.org/ns/attestation/v1';
const CAPABILITY_CONTEXT = 'https://kya-os.org/ns/capability/v1';
/** The context that maps the terms of a `DataIntegrityProof` (VC Data Integrity 1.0 §2.4.2). */
const DATA_INTEGRITY_CONTEXT = 'https://w3id.org/security/data-integrity/v2';
/** The context that maps the terms of a `BitstringStatusListEntry` (Bitstring Status List v1.0 §5.2). */
const STATUS_LIST_CONTEXT = 'https://www.w3.org/ns/credentials/status/v1';
const KYC = 'KYCCredential';
const KYB = 'KYBCredential';

// ── Parties ─────────────────────────────────────────────────────────────────────────────────────
const party = (name: string): KeyedParty => fixedParty(`org.kya-os/conformance/attestation/${name}`);
/** The issuer a relying party trusts for a person's KYC credential. */
const KYC_ISSUER = party('kyc-issuer');
/** The issuer a relying party trusts for the Entity's KYB credential, and the keeper of its status lists. */
const KYB_ISSUER = party('kyb-issuer');
/** The issuer a relying party trusts for the responsible party's KYB credential, and only for it. */
const PARTY_KYB_ISSUER = party('responsible-party-kyb-issuer');
/** The issuer the verifier trusts for capability credentials (§9.5). */
const CAPABILITY_ISSUER = party('capability-issuer');
/** Whoever signs a credential that names another issuer. */
const FORGER = party('forger');
/** The keys a did:web issuer the vectors serve the DID document of signs with: one for assertionMethod, one for authentication. */
const WEB_ISSUER_KEY = party('web-issuer');
const WEB_ISSUER_SECOND_KEY = party('web-issuer-second');
const WEB_ISSUER_AUTHENTICATION_KEY = party('web-issuer-authentication');
/** The person a human Entity's Card is about. */
const PERSON = party('person');
/** A caller that presents a Card that is not its own. */
const OTHER_CALLER = party('other-caller');
/** The key the agent did:web:example.com signs its per-request proofs with. */
const HOST_ENTITY_KEY = party('host-entity');

/** An Entity whose Card a credential about it was copied from. */
const OTHER_ENTITY = 'did:web:example.com:agents:other-agent';
/** A party that is no party of any Card the vectors carry. */
const SOMEONE_ELSE = 'did:web:someone-else.example';
/** A context a credential may list, which defines nothing a verifier reads. */
const OTHER_CONTEXT = 'https://example.com/contexts/other/v1';
/** An Entity whose DID is a bare did:web host, and that DID with its host's first letter in upper case. */
const HOST_ENTITY = 'did:web:example.com';
const HOST_ENTITY_UPPER = 'did:web:Example.com';
/** A did:web issuer spelled with its host in upper case: the same DID as the one a requirement names, not in normal form. */
const MISSPELT_WEB_ISSUER = 'did:web:KYB.example';
const NORMAL_WEB_ISSUER = 'did:web:kyb.example';
/** did:web:kyb.example with its host's first letter K (U+212A KELVIN SIGN), which Unicode case mapping, and no DNS rule, writes as "k". */
const KELVIN_SIGN_HOST = 'did:web:%E2%84%AAyb.example';
/** A did:web DID whose last segment percent-encodes the byte FF, which is not UTF-8. */
const NOT_UTF8_DID = 'did:web:example.com:agents:acme%FFpay';
/** A did:webvh issuer whose location is spelled with its host in upper case; its SCID is as written. */
const WEBVH_SCID = 'QmQMUhfnw2CVdT78AMNctNhispT5Y3XVHryT5ceEZfZgTS';
const MISSPELT_WEBVH_ISSUER = `did:webvh:${WEBVH_SCID}:KYB.example`;
const NORMAL_WEBVH_ISSUER = `did:webvh:${WEBVH_SCID}:kyb.example`;
/** A did:webvh DID with its SCID and no location after it, which did:webvh v1.0 does not allow. */
const WEBVH_NO_LOCATION = `did:webvh:${WEBVH_SCID}`;

/**
 * did:web:kyb.example with the "k" of its host percent-encoded, in lower-case hexadecimal: the same
 * DID, its host in lower case but a letter not written as it is, so not in normal form.
 */
const PERCENT_ENCODED_WEB_ISSUER = 'did:web:%6byb.example';
/** The Entity's DID with the "-" of its last segment percent-encoded: the same DID, spelled another way. */
const ENTITY_DID_PERCENT_ENCODED = 'did:web:example.com:agents:acme%2Dpay';
/** The Entity's DID with the ":" before its last segment percent-encoded: one segment, "agents:acme-pay", so another DID. */
const ENTITY_DID_COLON_ENCODED = 'did:web:example.com:agents%3Aacme-pay';
/** An issuer named by a URL that is not a DID, as VC Data Model 2.0 §4.7 lets a credential name one. */
const URL_ISSUER = 'https://kyb.example/issuer';
/** The Entity named by a URL that is not a DID. */
const URL_SUBJECT = 'https://example.com/agents/acme-pay';

/** A did:web issuer whose DID document a vector serves in `didDocuments`. */
const SERVED_WEB_ISSUER = 'did:web:attestations.example';

// ── Times: the verifier's clock is T0_MS, 2026-06-30T12:00:00Z ───────────────────────────────────
const VALID_FROM = '2026-01-01T00:00:00Z';
const VALID_UNTIL = '2027-01-01T00:00:00Z';
/** An end before T0_MS, past any clock tolerance. */
const ENDED = '2026-06-01T00:00:00Z';
/** A start after T0_MS, past any clock tolerance. */
const STARTS_LATER = '2026-12-01T00:00:00Z';
/** The most clock tolerance SPEC-ENTITY-CARD.md §4.1.2 rule 6 lets a verifier hold a bound with. */
const MAX_CLOCK_TOLERANCE_S = 600;
/** The instant `seconds` from T0_MS, as an RFC 3339 date-time in whole seconds. */
const fromT0 = (seconds: number): string => new Date(T0_MS + seconds * 1000).toISOString().replace('.000Z', 'Z');
/** An end one second more than the most clock tolerance before T0_MS, which every conformant verifier holds past. */
const ENDED_PAST_TOLERANCE = fromT0(-(MAX_CLOCK_TOLERANCE_S + 1));
/** A start one second more than the most clock tolerance after T0_MS. */
const STARTS_PAST_TOLERANCE = fromT0(MAX_CLOCK_TOLERANCE_S + 1);
/** An end half a millisecond more than the most clock tolerance before T0_MS, a fraction finer than a millisecond. */
const ENDED_PAST_TOLERANCE_FRACTION = new Date(T0_MS - MAX_CLOCK_TOLERANCE_S * 1000 - 1).toISOString().replace('Z', '5Z');
/** A start half a millisecond more than the most clock tolerance after T0_MS. */
const STARTS_PAST_TOLERANCE_FRACTION = new Date(T0_MS + MAX_CLOCK_TOLERANCE_S * 1000).toISOString().replace('Z', '5Z');
/** When each proof was made. */
const SIGNED_AT = '2026-01-01T00:00:00Z';
const numericDate = (dateTime: string): number => Date.parse(dateTime) / 1000;

// ── Signing ─────────────────────────────────────────────────────────────────────────────────────
const base64url = (base64: string): string => Buffer.from(base64, 'base64').toString('base64url');

/** `signer`'s key as a JWK, its private part the seed its label hashes to. */
function privateJwkOf(signer: KeyedParty): Ed25519PrivateJwk {
  return { kty: 'OKP', crv: 'Ed25519', x: base64url(signer.publicKey), d: base64url(signer.privateKey) };
}

function keyOf(signer: KeyedParty): KeyObject {
  return createPrivateKey({ key: privateJwkOf(signer), format: 'jwk' });
}

/**
 * `document` with a `DataIntegrityProof` of the `eddsa-jcs-2022` cryptosuite made for
 * `assertionMethod` by `signer`, under `verificationMethod` (its own key by default): the signature
 * over the SHA-256 of the proof's configuration, its `@context` the document's, followed by the
 * SHA-256 of the document, each in its RFC 8785 form. `configure` changes the proof's
 * configuration before it is signed, so that what it changes is signed too.
 */
function signed<T extends Record<string, unknown>>(
  document: T,
  signer: KeyedParty,
  verificationMethod: string = signer.kid,
  configure: (proof: Record<string, unknown>) => Record<string, unknown> = (proof) => proof,
): T & { proof: Record<string, unknown> } {
  const proof = configure({
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    created: SIGNED_AT,
    verificationMethod,
    proofPurpose: 'assertionMethod',
    '@context': document['@context'],
  });
  const hash = (value: unknown): Buffer => createHash('sha256').update(canonicalize(value)).digest();
  const signature = sign(null, Buffer.concat([hash(proof), hash(document)]), keyOf(signer));
  return { ...document, proof: { ...proof, proofValue: `z${base58Encode(new Uint8Array(signature))}` } };
}

/**
 * A compact JWT of the JSON texts `header` and `payload`, as written, signed with EdDSA by `signer`:
 * for a header or payload that names one member twice, which no object can hold.
 */
function compactJwtOfTexts(header: string, payload: string, signer: KeyedParty): string {
  const input = `${Buffer.from(header, 'utf8').toString('base64url')}.${Buffer.from(payload, 'utf8').toString('base64url')}`;
  return `${input}.${sign(null, Buffer.from(input, 'ascii'), keyOf(signer)).toString('base64url')}`;
}

/** A compact JWT of `payload` under `header`, signed with EdDSA by `signer`. */
function compactJwt(header: Record<string, unknown>, payload: Record<string, unknown>, signer: KeyedParty): string {
  const part = (value: unknown): string => Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
  const signingInput = `${part(header)}.${part(payload)}`;
  return `${signingInput}.${sign(null, Buffer.from(signingInput, 'ascii'), keyOf(signer)).toString('base64url')}`;
}

/** `jwt` with its signature rewritten by `rewrite`. */
function withSignature(jwt: string, rewrite: (signature: string) => string): string {
  const [header, payload, signature] = jwt.split('.') as [string, string, string];
  return `${header}.${payload}.${rewrite(signature)}`;
}

/** An Ed25519 signature of 86 characters with the four spare bits of its last character set: the same bytes, another spelling. */
function spareBitsSet(signature: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  if (signature.length !== 86) throw new Error('expected the 86 characters of an Ed25519 signature');
  const written = alphabet[alphabet.indexOf(signature.at(-1)!) | 0b1111]!;
  if (written === signature.at(-1)) throw new Error('expected a signature whose spare bits are clear');
  return `${signature.slice(0, -1)}${written}`;
}

// ── Status lists (W3C Bitstring Status List v1.0) ───────────────────────────────────────────────

/** Writes DEFLATE's bits (RFC 1951 §3.1.1): values least significant bit first, Huffman codes most significant first. */
class BitWriter {
  private readonly bytes: number[] = [];
  private current = 0;
  private filled = 0;

  value(value: number, count: number): void {
    for (let at = 0; at < count; at += 1) this.bit((value >>> at) & 1);
  }

  code(code: number, length: number): void {
    for (let at = length - 1; at >= 0; at -= 1) this.bit((code >>> at) & 1);
  }

  finish(): number[] {
    if (this.filled > 0) this.bytes.push(this.current);
    return this.bytes;
  }

  private bit(bit: number): void {
    this.current |= bit << this.filled;
    this.filled += 1;
    if (this.filled === 8) {
      this.bytes.push(this.current);
      this.current = 0;
      this.filled = 0;
    }
  }
}

/** A literal/length symbol in DEFLATE's fixed Huffman code (RFC 1951 §3.2.6). */
function fixedSymbol(writer: BitWriter, symbol: number): void {
  if (symbol <= 143) writer.code(0x30 + symbol, 8);
  else if (symbol <= 255) writer.code(0x190 + symbol - 144, 9);
  else if (symbol <= 279) writer.code(symbol - 256, 7);
  else writer.code(0xc0 + symbol - 280, 8);
}

/** The first length each length symbol from 257 stands for, and its extra bits (RFC 1951 §3.2.5). */
const LENGTH_BASES = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_EXTRA_BITS = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];

/** A copy of the byte before, `length` times (3 to 258): its length symbol and extra bits, then distance 1. */
function repeatPrevious(writer: BitWriter, length: number): void {
  let index = LENGTH_BASES.length - 1;
  while (LENGTH_BASES[index]! > length) index -= 1;
  fixedSymbol(writer, 257 + index);
  writer.value(length - LENGTH_BASES[index]!, LENGTH_EXTRA_BITS[index]!);
  writer.code(0, 5); // distance code 0: distance 1
}

/** `data` as one final DEFLATE block of fixed Huffman codes, each run of a byte a literal and copies of it. */
function deflateFixed(data: Uint8Array): number[] {
  const writer = new BitWriter();
  writer.value(1, 1); // BFINAL
  writer.value(1, 2); // BTYPE 01: fixed Huffman codes
  let at = 0;
  while (at < data.length) {
    const byte = data[at]!;
    let run = 1;
    while (at + run < data.length && data[at + run] === byte) run += 1;
    fixedSymbol(writer, byte);
    let rest = run - 1;
    while (rest >= 3) {
      // Leave no rest of one or two bytes, which no copy can take.
      const length = rest > 258 && rest < 261 ? rest - 3 : Math.min(rest, 258);
      repeatPrevious(writer, length);
      rest -= length;
    }
    for (; rest > 0; rest -= 1) fixedSymbol(writer, byte);
    at += run;
  }
  fixedSymbol(writer, 256); // end of block
  return writer.finish();
}

/** The CRC-32 GZIP's trailer states (RFC 1952 §8). */
function crc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * `data` as a GZIP member (RFC 1952): no name, no time, the operating system unknown, so it is the
 * same on every platform.
 */
export function gzipFixed(data: Uint8Array): Uint8Array {
  const littleEndian = (value: number): number[] => [value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, (value >>> 24) & 0xff];
  const header = [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff];
  return Uint8Array.from([...header, ...deflateFixed(data), ...littleEndian(crc32(data)), ...littleEndian(data.length)]);
}

/** 16 KiB, the 131,072 entries Bitstring Status List v1.0 §6.1 sets as a list's least. */
const LIST_BYTES = 16 * 1024;
const STATUS_BASE = 'https://kyb.example/credentials/status';
/** The KYB issuer's revocation list, as in Bitstring Status List v1.0 Example 1. */
const REVOCATION_LIST_URL = `${STATUS_BASE}/3`;
/** The KYB issuer's suspension list, as in Example 1. */
const SUSPENSION_LIST_URL = `${STATUS_BASE}/4`;
/** A list no vector serves. */
const UNSERVED_LIST_URL = `${STATUS_BASE}/9`;
/** Where the Entity serves the revocation list of its Cards, and the index of the Card's bit in it. */
const CARD_LIST_URL = 'https://example.com/status/cards';
const CARD_INDEX = 3;
/** The Entity, which keeps the revocation list of its Cards (§10.3), under the key its DID document lists. */
const ENTITY: KeyedParty = {
  did: ENTITY_DID,
  kid: KID,
  privateKey: Buffer.from(ENTITY_KEY.d, 'base64url').toString('base64'),
  publicKey: Buffer.from(ENTITY_KEY.x, 'base64url').toString('base64'),
};
/** The Entity's DID document, which lists its key under assertionMethod, as the signer of a status list's is read. */
const ENTITY_DOCUMENTS: Record<string, unknown> = {
  [ENTITY_DID]: {
    '@context': ['https://www.w3.org/ns/did/v1'],
    id: ENTITY_DID,
    verificationMethod: [{ id: KID, type: 'JsonWebKey2020', controller: ENTITY_DID, publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: ENTITY_KEY.x } }],
    assertionMethod: [KID],
  },
};
/** A revocation list another party than the KYB issuer issued and signed, at a URL the KYB issuer keeps. */
const OTHER_ISSUER_LIST_URL = `${STATUS_BASE}/5`;
/** A revocation list that names the KYB issuer as its issuer, signed by another party under its own key. */
const FORGED_LIST_URL = `${STATUS_BASE}/6`;
/** A revocation list the KYB issuer secured as a compact JWT, not with an embedded proof. */
const JWT_LIST_URL = `${STATUS_BASE}/7`;
/** The URL of a list of the KYB issuer's served over http. */
const HTTP_LIST_URL = 'http://kyb.example/credentials/status/3';
/** The indices Example 1 names, whose bits are clear. */
const EXAMPLE_REVOCATION_INDEX = 94567;
const EXAMPLE_SUSPENSION_INDEX = 23452;
/** An index whose bit is set in each list. */
const REVOKED_INDEX = 1001;
const SUSPENDED_INDEX = 2002;

/** A status list of `purpose` at `url`, its bits at `set` set, naming `issuer` as its issuer, unsigned. */
function unsignedStatusList(url: string, purpose: string, set: readonly number[], issuer: string): Record<string, unknown> {
  const bits = new Uint8Array(LIST_BYTES);
  for (const index of set) bits[index >>> 3] = bits[index >>> 3]! | (0x80 >>> (index & 7));
  return {
    '@context': [VC_V2],
    id: url,
    type: ['VerifiableCredential', 'BitstringStatusListCredential'],
    issuer,
    validFrom: VALID_FROM,
    validUntil: VALID_UNTIL,
    credentialSubject: {
      id: `${url}#list`,
      type: 'BitstringStatusList',
      statusPurpose: purpose,
      encodedList: `u${Buffer.from(gzipFixed(bits)).toString('base64url')}`,
    },
  };
}

/**
 * A status list of `purpose` at `url`, its bits at `set` set, signed by `signer` under its own key,
 * and naming `issuer` as its issuer: by default the KYB issuer, which keeps the KYB issuer's lists.
 */
function statusList(
  url: string,
  purpose: string,
  set: readonly number[],
  signer: KeyedParty = KYB_ISSUER,
  issuer: string = signer.did,
): Record<string, unknown> {
  return signed(unsignedStatusList(url, purpose, set, issuer), signer);
}

/**
 * The KYB issuer's status list of `purpose` at `url`, its bits at `set` set, secured as a compact
 * JWT, as VC-JOSE-COSE secures a VC Data Model 2.0 credential, signed with EdDSA under its own key:
 * the list is the payload, and it carries no embedded proof.
 */
function jwtStatusList(url: string, purpose: string, set: readonly number[]): string {
  return compactJwt({ alg: 'EdDSA', typ: 'vc+jwt', kid: KYB_ISSUER.kid }, unsignedStatusList(url, purpose, set, KYB_ISSUER.did), KYB_ISSUER);
}

const STATUS_LISTS: Record<string, unknown> = {
  [REVOCATION_LIST_URL]: statusList(REVOCATION_LIST_URL, 'revocation', [REVOKED_INDEX]),
  [SUSPENSION_LIST_URL]: statusList(SUSPENSION_LIST_URL, 'suspension', [SUSPENDED_INDEX]),
};

/** A Bitstring status entry of `purpose`, at `index` of the list at `url`. */
function statusEntry(purpose: string, url: string, index: number): Record<string, unknown> {
  return { id: `${url}#${index}`, type: 'BitstringStatusListEntry', statusPurpose: purpose, statusListIndex: String(index), statusListCredential: url };
}

// ── Credentials ─────────────────────────────────────────────────────────────────────────────────

type DataModel = '2.0' | '1.1';

interface CredentialSpec {
  /** The kind it lists, or the types it lists, `VerifiableCredential` first. */
  kind: string;
  types?: string[];
  issuer: KeyedParty;
  /** The issuer it names, when that is not `issuer`'s did:key. */
  issuerDid?: string;
  subject: Record<string, unknown>;
  model?: DataModel;
  /** Its `@context`, each entry a URL or an embedded context object. */
  contexts?: (string | Record<string, unknown>)[];
  start?: string;
  end?: string;
  status?: unknown;
}

/** The credential `spec` describes, unsigned, its window stated with its data model's members. */
function unsignedCredential(spec: CredentialSpec): Record<string, unknown> {
  const model = spec.model ?? '2.0';
  const [start, end] = [spec.start ?? VALID_FROM, spec.end ?? VALID_UNTIL];
  return {
    '@context': spec.contexts ?? [model === '2.0' ? VC_V2 : VC_V1, ATTESTATION_CONTEXT],
    type: spec.types ?? ['VerifiableCredential', spec.kind],
    issuer: spec.issuerDid ?? spec.issuer.did,
    ...(model === '2.0' ? { validFrom: start, validUntil: end } : { issuanceDate: start, expirationDate: end }),
    credentialSubject: spec.subject,
    ...(spec.status === undefined ? {} : { credentialStatus: spec.status }),
  };
}

/**
 * The credential `spec` describes, unsigned, as an object: one of VC Data Model 1.1, whose base
 * context maps neither the terms of its proof nor those of a status entry, lists after the
 * attestation context the status context when it states a `BitstringStatusListEntry`, then the
 * data integrity context, as SPEC-ENTITY-CARD.md §4.1.2 **Context** says it SHOULD and as the
 * package's `signCardCredential` writes it, unless `spec` gives its contexts.
 */
function objectDocument(spec: CredentialSpec): Record<string, unknown> {
  if (spec.contexts !== undefined || spec.model !== '1.1') return unsignedCredential(spec);
  const statesBitstringEntry = (Array.isArray(spec.status) ? spec.status : [spec.status]).some(
    (entry) => typeof entry === 'object' && entry !== null && (entry as Record<string, unknown>).type === 'BitstringStatusListEntry',
  );
  const contexts = [VC_V1, ATTESTATION_CONTEXT, ...(statesBitstringEntry ? [STATUS_LIST_CONTEXT] : []), DATA_INTEGRITY_CONTEXT];
  return unsignedCredential({ ...spec, contexts });
}

/** The credential `spec` describes, as an object its issuer signed. */
function objectCredential(spec: CredentialSpec): Record<string, unknown> {
  return signed(objectDocument(spec), spec.issuer);
}

/**
 * A KYB credential of the Entity as an object, signed by its issuer, whose `credentialStatus` is
 * `status`. The differential check (`card-attestation-differential.ts`) signs one for each set of
 * status entries it draws, so that it holds entries together in orders no vector holds them in.
 */
export function kybAttestationWithStatus(status: unknown): { type: string; vc: Record<string, unknown> } {
  return { type: KYB, vc: objectCredential(kyb({ status })) };
}

/**
 * A KYB credential the KYB issuer's key signed that names `issuerDid` as its issuer and is about
 * `subject`, as an object whose proof names `kid` or as a compact JWT whose header's `kid` is
 * `kid`, and a DID document of `issuerDid` that lists that key as `kid` under `assertionMethod`.
 * The differential check (`card-attestation-differential.ts`) signs one for each issuer and
 * subject spelling it draws, so that it holds rules 1 and 3 to 5 and Appendix D.6 to DIDs no
 * vector names.
 */
export function kybAttestationNaming(
  issuerDid: string,
  kid: string,
  subject: string,
  form: 'object' | 'jwt',
): { attestation: { type: string; vc: unknown }; document: Record<string, unknown> } {
  const spec = kyb({ issuerDid, subject: { id: subject, provider: 'Example KYB' } });
  const vc = form === 'object'
    ? signed(objectDocument(spec), KYB_ISSUER, kid)
    : compactJwt({ alg: 'EdDSA', typ: 'vc+jwt', kid }, unsignedCredential(spec), KYB_ISSUER);
  const document = {
    '@context': ['https://www.w3.org/ns/did/v1'],
    id: issuerDid,
    verificationMethod: [{ id: kid, type: 'JsonWebKey2020', controller: issuerDid, publicKeyJwk: ed25519Jwk(KYB_ISSUER) }],
    assertionMethod: [kid],
  };
  return { attestation: { type: KYB, vc }, document };
}

/**
 * The credential `spec` describes, as a compact JWT its issuer signed: a VC Data Model 2.0
 * credential as the payload (VC-JOSE-COSE), or a 1.1 credential in a VC-JWT's `vc` claim, its
 * issuer, subject and window stated as `iss`, `sub`, `nbf` and `exp` (VC Data Model 1.1 §6.3.1).
 */
function jwtCredential(spec: CredentialSpec): string {
  const credential = unsignedCredential(spec);
  if ((spec.model ?? '2.0') === '2.0') return compactJwt({ alg: 'EdDSA', typ: 'vc+jwt', kid: spec.issuer.kid }, credential, spec.issuer);
  const { id: subject, ...claims } = spec.subject;
  return compactJwt(
    { alg: 'EdDSA', typ: 'JWT', kid: spec.issuer.kid },
    {
      iss: spec.issuer.did,
      sub: subject,
      nbf: numericDate(spec.start ?? VALID_FROM),
      exp: numericDate(spec.end ?? VALID_UNTIL),
      vc: { '@context': credential['@context'], type: credential.type, credentialSubject: claims },
    },
    spec.issuer,
  );
}

/** The KYB credential of the Entity of {@link AGENT}, from the issuer trusted for it, with `changes`. */
const kyb = (changes: Partial<CredentialSpec> = {}): CredentialSpec => ({
  kind: KYB,
  issuer: KYB_ISSUER,
  subject: { id: ENTITY_DID, provider: 'Example KYB' },
  ...changes,
});

/** The KYC credential of {@link PERSON}, at IAL2, from the issuer trusted for it, with `changes`. */
const kyc = (changes: Partial<CredentialSpec> = {}): CredentialSpec => ({
  kind: KYC,
  issuer: KYC_ISSUER,
  subject: { id: PERSON.did, verificationLevel: 'IAL2', provider: 'Example KYC' },
  ...changes,
});

/** The KYB credential of the responsible party, {@link OWNER}, from the issuer trusted for it. */
const partyKyb = (): CredentialSpec => ({ kind: KYB, issuer: PARTY_KYB_ISSUER, subject: { id: OWNER, provider: 'Example KYB' } });

/** A capability credential that `payments.transfer` is the Entity's, listing `contexts`. */
function capabilityCredential(
  contexts: string[],
  changes: { issuer?: KeyedParty; subject?: Record<string, unknown>; end?: string } = {},
): Record<string, unknown> {
  const issuer = changes.issuer ?? CAPABILITY_ISSUER;
  return signed(
    {
      '@context': contexts,
      type: ['VerifiableCredential', 'CapabilityAttestationCredential'],
      issuer: issuer.did,
      validFrom: VALID_FROM,
      validUntil: changes.end ?? VALID_UNTIL,
      credentialSubject: changes.subject ?? { id: ENTITY_DID, capability: 'payments.transfer' },
    },
    issuer,
  );
}

/** `record` without its member `name`. */
function withoutMember(record: Record<string, unknown>, name: string): Record<string, unknown> {
  const { [name]: _removed, ...rest } = record;
  return rest;
}

/** `levels` objects nested one in another, `{"a": {"a": ... 1}}`, the outermost one level deep. */
function nestedObjects(levels: number): unknown {
  let value: unknown = 1;
  for (let level = 0; level < levels; level += 1) value = { a: value };
  return value;
}

/** The KYB credential of the Entity, its subject stating a member that holds `levels` objects nested one in another. */
const nestedKyb = (levels: number, changes: Partial<CredentialSpec> = {}): CredentialSpec =>
  kyb({ ...changes, subject: { id: ENTITY_DID, provider: 'Example KYB', nested: nestedObjects(levels) } });

/**
 * 2^53, the least integer above 2^53 - 1, so not a safe integer. RFC 8785 §3.2.2.3 writes it as
 * ECMA-262 does and asks only that an issuer SHOULD avoid it (Appendix B). Binary64 holds it
 * exactly and `JSON.stringify` writes it digit for digit, 9007199254740992, so every JSON parser
 * reads the file's text as this one integer.
 */
export const UNSAFE_INTEGER = 2 ** 53;

/** A string that is not well-formed Unicode: a high surrogate with no low surrogate after it. */
const LONE_SURROGATE = 'Acme \uD800 Pay';

/**
 * The credential `spec` describes as an object, its issuer having signed it with `signedContexts`
 * as its `@context`, and the contexts it lists past them appended after signing: its proof states
 * the `@context` signed, which an `eddsa-jcs-2022` proof is checked with in place of the
 * credential's own, so what was appended is not signed.
 */
function appendedAfterSigning(spec: CredentialSpec, signedContexts: string[]): Record<string, unknown> {
  const listed = objectDocument(spec)['@context'];
  return { ...signed(objectDocument({ ...spec, contexts: signedContexts }), spec.issuer), '@context': listed };
}

/**
 * The credential `spec` describes as an object, its issuer having signed it with `signedLast` as the
 * last entry of its `@context`, and `statedLast`, which JSON tells apart from it, written there after
 * signing: its proof states the `@context` signed.
 */
function lastContextRewritten(spec: CredentialSpec, signedLast: Record<string, unknown>, statedLast: Record<string, unknown>): Record<string, unknown> {
  const document = objectDocument(spec);
  const contexts = document['@context'] as unknown[];
  return { ...signed({ ...document, '@context': [...contexts, signedLast] }, spec.issuer), '@context': [...contexts, statedLast] };
}

/**
 * `value`, a Card of one credential as an object, as its JSON text with that credential's
 * `credentialSubject` stated twice: `first`, then the subject its issuer signed.
 */
function subjectStatedTwice(value: Record<string, unknown>, first: Record<string, unknown>): string {
  const text = JSON.stringify(value);
  const member = '"credentialSubject":';
  if (text.split(member).length !== 2) throw new Error('the Card does not state credentialSubject once');
  return text.replace(member, `${member}${JSON.stringify(first)},${member}`);
}

/** A did:web issuer the vectors name and serve no DID document for, so it cannot be resolved. */
export const UNSERVED_WEB_ISSUER = NORMAL_WEB_ISSUER;

/** The key of {@link UNSERVED_WEB_ISSUER} its credentials name, which no served document lists. */
export const UNSERVED_WEB_ISSUER_KEY = `${UNSERVED_WEB_ISSUER}#key-1`;

/** A KYB credential as a JWT from {@link UNSERVED_WEB_ISSUER}, under `header`. */
export function unservedIssuerJwt(header: Record<string, unknown>): string {
  return compactJwt(header, unsignedCredential(kyb({ issuerDid: UNSERVED_WEB_ISSUER })), KYB_ISSUER);
}

/**
 * A KYB credential as an object from {@link UNSERVED_WEB_ISSUER}, with `changes`, its proof made
 * under {@link UNSERVED_WEB_ISSUER_KEY} with its configuration changed by `configure` before
 * signing: well formed when neither changes anything, so only the resolution of its issuer would fail.
 */
export function unservedIssuerObject(
  configure: (proof: Record<string, unknown>) => Record<string, unknown> = (proof) => proof,
  changes: Partial<CredentialSpec> = {},
): Record<string, unknown> {
  return signed(objectDocument(kyb({ ...changes, issuerDid: UNSERVED_WEB_ISSUER })), KYB_ISSUER, UNSERVED_WEB_ISSUER_KEY, configure);
}

/**
 * A KYB credential as an object from {@link UNSERVED_WEB_ISSUER}, its unsigned document changed by
 * `change` and then signed under {@link UNSERVED_WEB_ISSUER_KEY}, so its proof covers the change.
 */
function unservedIssuerDocument(change: (document: Record<string, unknown>) => Record<string, unknown>): Record<string, unknown> {
  return signed(change(objectDocument(kyb({ issuerDid: UNSERVED_WEB_ISSUER }))), KYB_ISSUER, UNSERVED_WEB_ISSUER_KEY);
}

/**
 * A VC Data Model 1.1 KYB credential in a VC-JWT from {@link UNSERVED_WEB_ISSUER}, under
 * {@link UNSERVED_WEB_ISSUER_KEY}, its issuer, subject and window stated as `iss`, `sub`, `nbf` and
 * `exp`, `claims` stated in place of any of them: well formed when `claims` states none, so only the
 * resolution of its issuer would fail.
 */
export function unservedIssuerVcJwt(claims: Record<string, unknown> = {}): string {
  const { '@context': contexts, type } = unsignedCredential(kyb({ model: '1.1', issuerDid: UNSERVED_WEB_ISSUER }));
  return compactJwt(
    { alg: 'EdDSA', typ: 'JWT', kid: UNSERVED_WEB_ISSUER_KEY },
    {
      iss: UNSERVED_WEB_ISSUER,
      sub: ENTITY_DID,
      nbf: numericDate(VALID_FROM),
      exp: numericDate(VALID_UNTIL),
      vc: { '@context': contexts, type, credentialSubject: { provider: 'Example KYB' } },
      ...claims,
    },
    KYB_ISSUER,
  );
}

/** A did:web issuer of KYC credentials the vectors name and serve no DID document for, so it cannot be resolved. */
const UNSERVED_KYC_ISSUER = 'did:web:kyc.example';

/** `credential` with its proof's `proofValue`, base58btc multibase, rewritten as base64url multibase: the same signature bytes. */
function proofValueAsBase64url(credential: Record<string, unknown>): Record<string, unknown> {
  const proof = credential.proof as Record<string, unknown>;
  const signature = base58Decode((proof.proofValue as string).slice(1));
  return { ...credential, proof: { ...proof, proofValue: `u${Buffer.from(signature).toString('base64url')}` } };
}

// ── Cards ───────────────────────────────────────────────────────────────────────────────────────

const AGENT = { id: ENTITY_DID, entityType: 'agent', name: 'Acme Pay Agent', kid: KID, proofProfile: 'org.kya-os/proof.v1' };
const HUMAN = { id: PERSON.did, entityType: 'human', name: 'Alice' };
const HOST_AGENT = { id: HOST_ENTITY, entityType: 'agent', name: 'Example Agent' };
const KYB_HOST_AGENT = { id: NORMAL_WEB_ISSUER, entityType: 'agent', name: 'KYB Example Agent' };
/** The agent's Card naming its responsible party, which its delegation chain binds. */
const ACCOUNTABLE = { ...AGENT, responsibleParty: OWNER, delegationRef: 'urn:zcap:root>urn:zcap:del1' };

/** The accountability the Card's delegation chain recomputes to: the responsible party bound. */
const BOUND: EntityCardAccountabilityInput = { resourceOwner: OWNER, resource: RESOURCE, chain: DELEGATION_CHAIN, proofDid: ENTITY_DID, now: T0_MS };
/** The same chain held to a proof by another DID than its leaf invoker: the join fails, and the party is not bound. */
const JOIN_BROKEN: EntityCardAccountabilityInput = { ...BOUND, proofDid: AGENT_A };

/** A resource of the agent's own, which it delegates to itself. */
const OWN_RESOURCE = `${ENTITY_DID}:payments`;
/** A chain of one hop, its root, that the agent issued to itself over its own resource: it recomputes to the agent as its own responsible party. */
const SELF_CHAIN: unknown[] = [(({ credentialStatus: _status, ...root }) => ({
  ...root,
  issuer: ENTITY_DID,
  credentialSubject: { ...(root.credentialSubject as Record<string, unknown>), invoker: ENTITY_DID, parentCapability: OWN_RESOURCE, invocationTarget: OWN_RESOURCE },
}))(DELEGATION_CHAIN[0] as Record<string, unknown>)];
/** The agent's Card naming its own id as its responsible party, which its one-hop chain binds. */
const SELF_ACCOUNTABLE = { ...AGENT, responsibleParty: ENTITY_DID, delegationRef: 'urn:zcap:root' };
/** The accountability the agent's own chain recomputes to: the agent bound as its own responsible party. */
const SELF_BOUND: EntityCardAccountabilityInput = { resourceOwner: ENTITY_DID, resource: OWN_RESOURCE, chain: SELF_CHAIN, proofDid: ENTITY_DID, now: T0_MS };
/** The same chain held to a proof by another DID than its leaf invoker, so the agent is not bound as its responsible party. */
const SELF_JOIN_BROKEN: EntityCardAccountabilityInput = { ...SELF_BOUND, proofDid: AGENT_A };

type Attestation = [type: string, vc: unknown];

function card(base: Record<string, unknown>, attestations: readonly Attestation[]): Record<string, unknown> {
  return attestations.length === 0 ? base : { ...base, attestations: attestations.map(([type, vc]) => ({ type, vc })) };
}

// ── Requirements and what is reported ───────────────────────────────────────────────────────────

const kybOfEntity = (required?: boolean): EntityCardRequirement => ({
  type: KYB,
  subject: 'entity',
  issuers: [KYB_ISSUER.did],
  ...(required === undefined ? {} : { required }),
});
const kybOfParty = (required?: boolean): EntityCardRequirement => ({
  type: KYB,
  subject: 'responsibleParty',
  issuers: [PARTY_KYB_ISSUER.did],
  ...(required === undefined ? {} : { required }),
});
/** A requirement the Card need not meet of a KYB credential of the Entity from {@link UNSERVED_WEB_ISSUER}. */
const unservedRequirement = (): EntityCardRequirement => ({ ...kybOfEntity(false), issuers: [UNSERVED_WEB_ISSUER] });
const kycOfEntity = (required?: boolean): EntityCardRequirement => ({
  type: KYC,
  subject: 'entity',
  issuers: [KYC_ISSUER.did],
  minLevel: 'IAL2',
  ...(required === undefined ? {} : { required }),
});

/**
 * The transient codes SPEC-ENTITY-CARD.md §4.1.2 lists, each saying something the verifier depends
 * on failed, so asking again may decide otherwise: each is reported `transient`, and no other code.
 * The runner holds them, since it reads a vector that allows codes of both kinds by them.
 */
export { TRANSIENT_CODES };
const transient = (code: string): boolean => TRANSIENT_CODES.has(code);

const VERIFIED: EntityCardAttestationReport = { recognized: true, checked: true, verified: true };
const NOT_CHECKED: EntityCardAttestationReport = { recognized: true, checked: false, verified: false };
/** An attestation of a kind this version does not define: not checked, with no code. */
const UNRECOGNIZED: EntityCardAttestationReport = { recognized: false, checked: false, verified: false };
const refused = (code: string): EntityCardAttestationReport => ({ recognized: true, checked: true, verified: false, code, transient: transient(code) });
const met = (forCaller = false): EntityCardRequirementReport => ({ met: true, forCaller });
const notMet = (code: string): EntityCardRequirementReport => ({ met: false, code, transient: transient(code) });

// ── Vectors ─────────────────────────────────────────────────────────────────────────────────────

/** What the reference reports of a vector's Card (REFERENCE-IMPLEMENTATION.md): each code the one it gives. */
type ReferenceExpectation = Omit<EntityCardExpectation, 'attestations' | 'requiredAttestations' | 'code'> & {
  attestations: EntityCardAttestationReport[];
  requiredAttestations?: EntityCardRequirementReport[];
  code?: string;
};

/**
 * Where a credential or the Card a vector carries breaks more than one rule, every code the
 * normative suite allows each attestation, each requirement and the Card given here to report, the
 * reference's among them, as SPEC-ENTITY-CARD.md leaves to the Verifier which of their codes it
 * reports (CONFORMANCE.md, "The normative suite and the reference suite"). `attestation_codes.py`
 * derives the same sets from the rules, and holds the vectors to them.
 */
interface Allowed {
  attestations?: readonly (readonly string[] | undefined)[];
  requiredAttestations?: readonly (readonly string[] | undefined)[];
  code?: readonly string[];
}

/**
 * How a vector splits between the two suites: `allowed`, what the normative suite allows of it
 * where it allows more than the reference's codes; and `referenceOnly`, for a vector that holds
 * only what the reference does where the specification leaves the Verifier a choice, why it does,
 * so that only the reference suite holds it.
 */
interface Split {
  allowed?: Allowed;
  referenceOnly?: string;
}

/** The split of each vector {@link vector} made. */
const SPLITS = new WeakMap<ConformanceVector, Split>();

/** Why a vector that holds two lettered checks of rule 5 the credential fails is the reference suite's. */
const RULE5_ORDER = 'which lettered check of rule 5 gives the code where the credential fails more than one is the order the reference makes them in';
/** Why a vector that holds two status entries that each fail is the reference suite's. */
const RULE7_ORDER = 'which of two status entries that each refuse the credential gives its code is the order the reference reads them in';
/** Why a vector whose Card two checks refuse, neither transient, is the reference suite's. */
const CARD_ORDER = 'which of two refusals of the Card, neither transient, gives its code is the order §11.1 step 6 takes them in, the reference\'s';
/**
 * Why a vector whose Card states a revocation entry the checker cannot read is the reference
 * suite's: what it holds is CARD_ORDER, and a Verifier that read the entry's list too could refuse
 * the Card otherwise, and so decide the binding of its party otherwise.
 */
const CARD_ENTRY_ORDER = `${CARD_ORDER}; a Verifier that read the entry's list too could refuse the Card otherwise`;
/** What the normative suite allows a credential about no party of the Card that breaks rule 1 or 2 to report. */
const UNREAD_OTHER_PARTY = ['attestation_malformed', 'attestation_subject_mismatch', 'untrusted_issuer'];

/**
 * An `entity-card` vector at the verifier's clock {@link T0_MS}. It expects `fail` exactly when
 * `expected` names the code the Card is refused with, and states whether that code is transient.
 * `split` says how the normative suite holds it ({@link Split}).
 */
function vector(
  id: string,
  description: string,
  reason: string,
  input: Omit<EntityCardInput, 'nowMs'> & { expected: ReferenceExpectation },
  split: Split = {},
): ConformanceVector {
  const { expected: stated, ...rest } = input;
  const expected = stated.code === undefined ? stated : { ...stated, transient: transient(stated.code) };
  const made: ConformanceVector = {
    id: `entity-card/${id}`,
    category: 'entity-card',
    description,
    expected: expected.code === undefined ? 'pass' : 'fail',
    reason,
    input: { ...rest, nowMs: T0_MS } satisfies EntityCardInput,
    expectedReport: expected,
  };
  SPLITS.set(made, split);
  return made;
}

/**
 * A rule vector: the agent's Card carries one attestation, which a requirement that the Card need
 * not meet asks for, so the Card is accepted and the attestation and the requirement are each
 * reported with the code `code` and `requirementCode` say. Where its credential also breaks rules
 * whose codes `alsoBreaks` gives, the normative suite allows the attestation any of them, and the
 * requirement too where it takes the attestation's code.
 */
function ruleVector(
  id: string,
  description: string,
  reason: string,
  attestation: Attestation,
  code: string,
  options: {
    requirementCode?: string;
    base?: Record<string, unknown>;
    requirements?: EntityCardRequirement[];
    statusLists?: Record<string, unknown>;
    didDocuments?: Record<string, unknown>;
    accountability?: EntityCardAccountabilityInput;
    /** Whether the reference refuses the credential before its issuer is resolved, so it resolves no DID. */
    beforeResolution?: boolean;
    /** The codes of the other rules the credential breaks, besides the one whose code the reference gives. */
    alsoBreaks?: readonly string[];
    /** Why only the reference suite holds the vector ({@link Split}). */
    referenceOnly?: string;
  } = {},
): ConformanceVector {
  const requirements = options.requirements ?? [kybOfEntity(false)];
  const codes = options.alsoBreaks === undefined ? undefined : [code, ...options.alsoBreaks];
  const allowed: Allowed | undefined = codes === undefined
    ? undefined
    : { attestations: [codes], requiredAttestations: [options.requirementCode === undefined ? codes : undefined] };
  return vector(id, description, reason, {
    card: card(options.base ?? AGENT, [attestation]),
    ...(options.accountability ? { accountability: options.accountability } : {}),
    requireAttestations: requirements,
    ...(options.statusLists ? { statusLists: options.statusLists } : {}),
    ...(options.didDocuments ? { didDocuments: options.didDocuments } : {}),
    expected: {
      attestations: [refused(code)],
      requiredAttestations: requirements.map((_, index) => notMet(index === 0 ? (options.requirementCode ?? code) : 'attestation_required')),
      ...(options.beforeResolution ? { didResolutions: 0 } : {}),
    },
  }, {
    ...(allowed === undefined ? {} : { allowed }),
    ...(options.referenceOnly === undefined ? {} : { referenceOnly: options.referenceOnly }),
  });
}

/** A Card proof of {@link REQUEST} by `did`, as the caller sends it, and how the verifier holds it. */
async function callerProof(did: string, kid: string, privateJwk: Ed25519PrivateJwk): Promise<CardProofInput> {
  const signer = await ed25519SignerFromJwk({ did, kid, privateJwk });
  const minted = await buildCardProof(REQUEST, signer, { audience: AUDIENCE, nonce: NONCE, now: () => T0_MS });
  return {
    proof: minted[KYA_OS_CARD_PROOF_META_KEY],
    request: REQUEST,
    jwks: { keys: [{ kty: 'OKP', crv: 'Ed25519', x: privateJwk.x, kid }] },
    expectedAudience: AUDIENCE,
    nowMs: T0_MS,
    skewSeconds: 5,
  };
}

/** Rule 1: a credential of one of the two forms, of one data model, each JWT part spelled one way. */
function wellFormedVectors(): ConformanceVector[] {
  const payloadJwt = jwtCredential(kyb());
  const unserved = { requirements: [unservedRequirement()], beforeResolution: true };
  return [
    ruleVector('attestation-base-context-not-first',
      'A KYB credential whose @context lists the attestation context before the VC Data Model 2.0 base context',
      'Rule 1: a credential lists its data model\'s base context first, so this one is attestation_malformed; the requirement takes its code, since a credential that could not be read could have met it',
      [KYB, objectCredential(kyb({ contexts: [ATTESTATION_CONTEXT, VC_V2] }))], 'attestation_malformed'),
    ruleVector('attestation-type-no-verifiable-credential',
      'A KYB credential from did:web:kyb.example, an issuer the requirement names whose DID document the vector does not serve, whose type is ["KYBCredential"], not listing VerifiableCredential',
      'Rule 1: a credential\'s type lists VerifiableCredential, so this one is attestation_malformed, before its issuer is resolved, though its type lists the attestation\'s',
      [KYB, unservedIssuerObject(undefined, { types: [KYB] })], 'attestation_malformed', unserved),
    ruleVector('attestation-issuer-not-a-did',
      'A KYB credential whose issuer is https://kyb.example/issuer, a URL that is not a DID, as VC Data Model 2.0 §4.7 lets a credential name one, its proof under that URL then "#key-1"',
      'Rule 1: a credential names one issuer DID, so this one is attestation_malformed, before any issuer is resolved; it could not be read to name an issuer, so it is a candidate, and the requirement naming did:web:kyb.example takes its code. Its issuer is also none the requirement names, which rule 4 refuses as untrusted_issuer',
      [KYB, signed(objectDocument(kyb({ issuerDid: URL_ISSUER })), KYB_ISSUER, `${URL_ISSUER}#key-1`)], 'attestation_malformed',
      { ...unserved, alsoBreaks: ['untrusted_issuer'] }),
    ruleVector('attestation-subject-not-a-did',
      'A KYB credential from did:web:kyb.example, whose DID document the vector does not serve, whose credentialSubject.id is https://example.com/agents/acme-pay, a URL that is not a DID',
      'Rule 1: a credential names one subject DID, so this one is attestation_malformed, before its issuer is resolved, and the reference never compares it with the Card\'s id. Its subject is also no party of the Card, which rule 3 refuses as attestation_subject_mismatch, so no issuer is trusted for it, which rule 4 refuses as untrusted_issuer',
      [KYB, unservedIssuerObject(undefined, { subject: { id: URL_SUBJECT, provider: 'Example KYB' } })], 'attestation_malformed',
      { ...unserved, alsoBreaks: ['attestation_subject_mismatch', 'untrusted_issuer'] }),
    ruleVector('attestation-subject-array-of-two',
      'A KYB credential from did:web:kyb.example, whose DID document the vector does not serve, whose credentialSubject is an array of two subjects, the Entity and another Entity',
      'Rule 1: a credential names exactly one subject, so this one is attestation_malformed, before its issuer is resolved, whichever of its subjects a verifier would read first',
      [KYB, unservedIssuerDocument((document) => ({
        ...document,
        credentialSubject: [{ id: ENTITY_DID, provider: 'Example KYB' }, { id: OTHER_ENTITY, provider: 'Example KYB' }],
      }))], 'attestation_malformed', unserved),
    ruleVector('attestation-jwt-payload-v1-credential',
      'A KYB credential of VC Data Model 1.1 secured as the payload of a JWT, which VC-JOSE-COSE does for a 2.0 credential only',
      'Rule 1: as a JWT, a 1.1 credential is in a VC-JWT\'s vc claim and a 2.0 credential is the payload, so this one is attestation_malformed',
      [KYB, compactJwt({ alg: 'EdDSA', typ: 'vc+jwt', kid: KYB_ISSUER.kid }, unsignedCredential(kyb({ model: '1.1' })), KYB_ISSUER)], 'attestation_malformed'),
    ruleVector('attestation-jwt-signature-padded',
      'A KYB credential as a JWT whose signature is written with "==" after it',
      'Rule 1: each part of a JWT is base64url as RFC 7515 §2 writes it, with no padding, so each JWT has one spelling; this one is attestation_malformed, though its signature bytes verify',
      [KYB, withSignature(payloadJwt, (signature) => `${signature}==`)], 'attestation_malformed'),
    ruleVector('attestation-jwt-signature-spare-bits',
      'A KYB credential as a JWT whose signature has the four spare bits of its last character set',
      'Rule 1: an encoder writes no set bits past the last byte (RFC 4648 §3.5), so this spelling of the same signature bytes is attestation_malformed',
      [KYB, withSignature(payloadJwt, spareBitsSet)], 'attestation_malformed'),
    ruleVector('attestation-jwt-iss-not-issuer',
      'A VC Data Model 2.0 KYB credential as a JWT, signed by the trusted KYB issuer, whose payload states an iss of another party than its issuer',
      'Rule 1: a JWT\'s iss, when it states one, is the same string as the credential\'s issuer, so that neither alone names the issuer; this one is attestation_malformed, though its signature verifies under the key of the issuer it names',
      [KYB, compactJwt({ alg: 'EdDSA', typ: 'vc+jwt', kid: KYB_ISSUER.kid }, { ...unsignedCredential(kyb()), iss: FORGER.did }, KYB_ISSUER)], 'attestation_malformed'),
    ruleVector('attestation-jwt-sub-not-subject',
      'A VC Data Model 1.1 KYB credential in a VC-JWT, signed by the trusted KYB issuer, whose sub is the Entity and whose vc claim\'s credentialSubject.id is another Entity',
      'Rule 1: a JWT\'s sub is the same string as its credentialSubject.id, so that neither alone names the subject; this one is attestation_malformed',
      [KYB, compactJwt(
        { alg: 'EdDSA', typ: 'JWT', kid: KYB_ISSUER.kid },
        {
          iss: KYB_ISSUER.did,
          sub: ENTITY_DID,
          nbf: numericDate(VALID_FROM),
          exp: numericDate(VALID_UNTIL),
          vc: { '@context': [VC_V1, ATTESTATION_CONTEXT], type: ['VerifiableCredential', KYB], credentialSubject: { id: OTHER_ENTITY, provider: 'Example KYB' } },
        },
        KYB_ISSUER,
      )], 'attestation_malformed'),
    ruleVector('attestation-jwt-v2-iss-no-issuer',
      'A VC Data Model 2.0 KYB credential as the payload of a JWT, signed by the trusted KYB issuer under the key its header names, whose payload states that issuer as its iss and states no issuer',
      'Rule 1: VC Data Model 2.0 §4.7 requires every credential to state its issuer, so a 2.0 credential that a JWT secures states its issuer, and the JWT\'s iss alone does not name it; this one is attestation_malformed, though its signature verifies under the key of the issuer its iss names',
      [KYB, compactJwt({ alg: 'EdDSA', typ: 'vc+jwt', kid: KYB_ISSUER.kid }, { iss: KYB_ISSUER.did, ...withoutMember(unsignedCredential(kyb()), 'issuer') }, KYB_ISSUER)], 'attestation_malformed'),
    ruleVector('attestation-v2-expiration-date',
      'A VC Data Model 2.0 KYB credential that states, beside its validFrom and validUntil, the 1.1 member expirationDate',
      'Rule 1: a credential states its window with its own data model\'s members only, so that no verifier reads one end and another a second; this one is attestation_malformed, though each date it states is inside the window',
      [KYB, signed({ ...objectDocument(kyb()), expirationDate: VALID_UNTIL }, KYB_ISSUER)], 'attestation_malformed'),
    ruleVector('attestation-v1-no-issuance-date',
      'A VC Data Model 1.1 KYB credential as an object that states an expirationDate and no issuanceDate',
      'Rule 1: VC Data Model 1.1 requires issuanceDate, which only a VC-JWT may state as its nbf, so this one is attestation_malformed',
      [KYB, signed(withoutMember(objectDocument(kyb({ model: '1.1' })), 'issuanceDate'), KYB_ISSUER)], 'attestation_malformed'),
    ruleVector('attestation-v2-valid-until-no-offset',
      'A VC Data Model 2.0 KYB credential from did:web:kyb.example, whose DID document the vector does not serve, whose validUntil is "2099-01-01T00:00:00", a date-time with no offset from UTC',
      'Rule 1: each date of a credential\'s window is an RFC 3339 date-time with its offset from UTC, which names one instant, so this one is attestation_malformed, before its issuer is resolved, though it ends after the verifier\'s clock at any offset',
      [KYB, unservedIssuerObject(undefined, { end: '2099-01-01T00:00:00' })], 'attestation_malformed', unserved),
    ruleVector('attestation-v1-expiration-date-no-offset',
      'A VC Data Model 1.1 KYB credential from did:web:kyb.example, whose DID document the vector does not serve, whose expirationDate is "2099-01-01T00:00:00", an XML Schema dateTime with no offset from UTC',
      'Rule 1: a 1.1 date may leave its offset out, but such a date names no one instant to hold a window to, so a credential\'s window states each date with its offset, in 1.1 as in 2.0; this one is attestation_malformed, before its issuer is resolved',
      [KYB, unservedIssuerObject(undefined, { model: '1.1', end: '2099-01-01T00:00:00' })], 'attestation_malformed', unserved),
    ruleVector('attestation-proof-expires-date-only',
      'A KYB credential as an object from did:web:kyb.example, whose DID document the vector does not serve, with a proof whose expires is "2099-01-01", a date with no time',
      'Rule 1: a proof\'s expires is a date of the credential\'s window, which rule 6 ends at, so it is an RFC 3339 date-time with its offset from UTC, and this one is attestation_malformed, before its issuer is resolved, never invalid_proof, the code of a proof\'s created',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, expires: '2099-01-01' }))], 'attestation_malformed', unserved),
    ruleVector('attestation-proof-expires-number',
      'The same credential from did:web:kyb.example, its proof\'s expires the number 4070908800, the NumericDate of 2099-01-01T00:00:00Z',
      'Rule 1: a proof\'s expires is an RFC 3339 date-time, not a NumericDate, which only a JWT\'s exp and nbf state, so this one is attestation_malformed, before its issuer is resolved',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, expires: numericDate('2099-01-01T00:00:00Z') }))], 'attestation_malformed', unserved),
    ruleVector('attestation-jwt-exp-not-numeric-date',
      'A VC Data Model 1.1 KYB credential in a VC-JWT from did:web:kyb.example, whose DID document the vector does not serve, whose exp is the string "2099-01-01T00:00:00Z"',
      'Rule 1: a JWT\'s exp is a finite NumericDate, a number of seconds, so this one is attestation_malformed, before its issuer is resolved, though the string is a date-time after the verifier\'s clock',
      [KYB, unservedIssuerVcJwt({ exp: '2099-01-01T00:00:00Z' })], 'attestation_malformed', unserved),
    ruleVector('attestation-jwt-nbf-not-numeric-date',
      'The same VC-JWT from did:web:kyb.example, its exp a NumericDate and its nbf the string "2026-01-01T00:00:00Z"',
      'Rule 1: a JWT\'s nbf is a finite NumericDate, so this one is attestation_malformed, before its issuer is resolved, though the string is a date-time before the verifier\'s clock',
      [KYB, unservedIssuerVcJwt({ nbf: VALID_FROM })], 'attestation_malformed', unserved),
    ruleVector('attestation-no-proof',
      'A KYB credential as an object from did:web:kyb.example, whose DID document the vector does not serve, that states no proof',
      'Rule 1(a): a credential as an object is one that states a proof, so an object that states none is of neither form and is attestation_malformed, before its issuer is resolved, never invalid_proof, the code of a proof that is not one proof',
      [KYB, objectDocument(kyb({ issuerDid: UNSERVED_WEB_ISSUER }))], 'attestation_malformed', unserved),
    ruleVector('attestation-status-null',
      'A KYB credential as an object from did:web:kyb.example, whose DID document the vector does not serve, whose credentialStatus is null',
      'Rule 1(g) and **Checks**: a member stated as null is stated, and a credentialStatus is an object or an array of objects, so this one is attestation_malformed, before its issuer is resolved, never a credential that states no status',
      [KYB, unservedIssuerObject(undefined, { status: null })], 'attestation_malformed', unserved),
    ruleVector('attestation-jwt-exp-null',
      'A VC Data Model 1.1 KYB credential in a VC-JWT from did:web:kyb.example, whose DID document the vector does not serve, whose exp is null',
      'Rule 1(f) and **Checks**: a member stated as null is stated, and a JWT\'s exp is a finite NumericDate, so this one is attestation_malformed, before its issuer is resolved, never a JWT whose window has no end',
      [KYB, unservedIssuerVcJwt({ exp: null })], 'attestation_malformed', unserved),
    ruleVector('attestation-jwt-nbf-null',
      'The same VC-JWT from did:web:kyb.example, its exp a NumericDate and its nbf null',
      'Rule 1(f) and **Checks**: a JWT\'s nbf, stated as null, is no finite NumericDate, so this one is attestation_malformed, before its issuer is resolved, never a JWT whose window has no start',
      [KYB, unservedIssuerVcJwt({ nbf: null })], 'attestation_malformed', unserved),
    ruleVector('attestation-string-lone-surrogate',
      'A KYB credential from did:web:kyb.example, an issuer the requirement names whose DID document the vector does not serve, whose subject states a legalName holding a lone high surrogate, its proof made over the form a canonicalizer that escapes it writes',
      'Rule 1: a credential as an object has an RFC 8785 form, so it holds no string that is not well-formed Unicode; this one has none, so it is attestation_malformed before its issuer is resolved or its proof read, though its subject states members a verifier does not read',
      [KYB, unservedIssuerObject(undefined, { subject: { id: ENTITY_DID, provider: 'Example KYB', legalName: LONE_SURROGATE } })], 'attestation_malformed',
      { requirements: [unservedRequirement()], beforeResolution: true }),
    ruleVector('attestation-v2-valid-until-unicode-digits',
      'A VC Data Model 2.0 KYB credential from did:web:kyb.example, whose DID document the vector does not serve, whose validUntil is "٢٠٩٩-01-01T00:00:00Z", its year written in ARABIC-INDIC DIGITs',
      'Rule 1: each date of a credential\'s window is an RFC 3339 date-time, whose DIGIT is an ASCII digit (RFC 3339 §5.6, RFC 5234 Appendix B.1), so this one is attestation_malformed, before its issuer is resolved, though a reader that takes any Unicode decimal digit for a digit reads a date after the verifier\'s clock',
      [KYB, unservedIssuerObject(undefined, { end: '٢٠٩٩-01-01T00:00:00Z' })], 'attestation_malformed', unserved),
    ruleVector('attestation-jwt-kid-number-before-resolution',
      'A VC Data Model 2.0 KYB credential as a JWT from did:web:kyb.example, whose DID document the vector does not serve, its header\'s kid the number 1',
      'Rule 1: a JWT header\'s kid, when it states one, is a string, as RFC 7515 §4.1.4 requires, so this one is attestation_malformed, before its issuer is resolved, and never a key id rule 5 reads',
      [KYB, unservedIssuerJwt({ alg: 'EdDSA', typ: 'vc+jwt', kid: 1 })], 'attestation_malformed', unserved),
    vector('attestation-nesting-64',
      'A KYB credential its trusted issuer signed, as an object and as a JWT, whose subject states a member that holds 62 objects nested one in another, so that its arrays and objects nest exactly 64 levels deep, the credential level 1 and its credentialSubject level 2',
      'Rule 1: a verifier accepts a credential nested exactly 64 levels deep, so both verify and meet the requirement',
      {
        card: card(AGENT, [[KYB, objectCredential(nestedKyb(62))], [KYB, jwtCredential(nestedKyb(62))]]),
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [VERIFIED, VERIFIED], requiredAttestations: [met()] },
      }),
    ruleVector('attestation-nesting-65-before-resolution',
      'A KYB credential from did:web:kyb.example, whose DID document the vector does not serve, whose subject states a member that holds 63 objects nested one in another, so that its arrays and objects nest 65 levels deep',
      'Rule 1: a credential\'s arrays and objects nest no more than 64 levels deep, so this one is attestation_malformed, before its issuer is resolved, though any canonicalizer can write it',
      [KYB, unservedIssuerObject(undefined, { subject: (nestedKyb(63)).subject })], 'attestation_malformed', unserved),
    ruleVector('attestation-jwt-nesting-65-before-resolution',
      'The same credential as a JWT from did:web:kyb.example, its payload the credential, so that the payload nests 65 levels deep',
      'Rule 1: a JWT\'s payload is counted from its outermost object, so this one nests 65 levels deep and is attestation_malformed, before its issuer is resolved',
      [KYB, compactJwt({ alg: 'EdDSA', typ: 'vc+jwt', kid: UNSERVED_WEB_ISSUER_KEY }, unsignedCredential(nestedKyb(63, { issuerDid: UNSERVED_WEB_ISSUER })), KYB_ISSUER)], 'attestation_malformed', unserved),
    ruleVector('attestation-status-not-objects',
      'A KYB credential whose credentialStatus is the URL of its issuer\'s revocation list, a string, not an entry',
      'Rule 1: a credentialStatus is an object or an array of objects, so this one is attestation_malformed, before any list is read',
      [KYB, objectCredential(kyb({ status: REVOCATION_LIST_URL }))], 'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-no-type',
      'A KYB credential from did:web:kyb.example, whose DID document the vector does not serve, with a revocation status entry that states no type',
      'Rule 1: each status entry states its type, as VC Data Model 2.0 §4.10 and 1.1 §4.9 require, so this one is attestation_malformed, before its issuer is resolved or any list is read. The Verifier also has no checker for an entry of no type, which rule 7(b) refuses as configuration_error',
      [KYB, unservedIssuerObject(undefined, { status: withoutMember(statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), 'type') })], 'attestation_malformed',
      { requirements: [unservedRequirement()], statusLists: STATUS_LISTS, beforeResolution: true, alsoBreaks: ['configuration_error'] }),
    ruleVector('attestation-status-type-empty',
      'A KYB credential from did:web:kyb.example, whose DID document the vector does not serve, with a revocation status entry whose type is [], an array that lists no type',
      'Rule 1: each status entry states its type as a string or a non-empty array of strings, as VC Data Model 2.0 §4.10 and 1.1 §4.9 require, so this one is attestation_malformed, before its issuer is resolved or any list is read. The Verifier also has no checker for an entry that lists no type, which rule 7(b) refuses as configuration_error, the code the reference does not give it',
      [KYB, unservedIssuerObject(undefined, { status: { ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), type: [] } })], 'attestation_malformed',
      { requirements: [unservedRequirement()], statusLists: STATUS_LISTS, beforeResolution: true, alsoBreaks: ['configuration_error'] }),
    ruleVector('attestation-status-no-purpose',
      'A KYB credential from did:web:kyb.example, whose DID document the vector does not serve, with a BitstringStatusListEntry that states no statusPurpose, at an index whose bit is clear in the revocation list',
      'Rule 1: a BitstringStatusListEntry states its statusPurpose as a string, as Bitstring Status List v1.0 §2.1 requires, so this one is attestation_malformed, before its issuer is resolved or any list is read, and is never read as a revocation entry. The Verifier also has no checker for an entry of no purpose, which rule 7(b) refuses as configuration_error',
      [KYB, unservedIssuerObject(undefined, { status: withoutMember(statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), 'statusPurpose') })], 'attestation_malformed',
      { requirements: [unservedRequirement()], statusLists: STATUS_LISTS, beforeResolution: true, alsoBreaks: ['configuration_error'] }),
    ruleVector('attestation-context-appended-v2',
      'A human\'s KYC credential its issuer signed with the VC Data Model 2.0 base context alone as its @context, the attestation context appended after signing, its proof\'s @context as signed',
      'Rule 1: a credential as an object whose proof states an @context states that same @context; an eddsa-jcs-2022 proof is checked with its own @context in place of the credential\'s, so the appended context is not signed and anyone could have appended it: attestation_malformed, though the proof verifies over what was signed',
      [KYC, appendedAfterSigning(kyc(), [VC_V2])], 'attestation_malformed',
      { base: HUMAN, requirements: [kycOfEntity(false)] }),
    ruleVector('attestation-context-appended-v1',
      'A VC Data Model 1.1 KYB credential as an object its issuer signed with the 1.1 base context alone as its @context, the attestation and data integrity contexts appended after signing',
      'Rule 1: the proof states another @context than the credential, so the contexts the credential lists past the proof\'s are not signed: attestation_malformed, though the proof verifies over what was signed',
      [KYB, appendedAfterSigning(kyb({ model: '1.1' }), [VC_V1])], 'attestation_malformed'),
    ruleVector('attestation-context-true-signed-as-one',
      'A KYB credential as an object whose @context ends with the embedded context {"@protected": true}, its issuer having signed it with {"@protected": 1} there, its proof\'s @context as signed',
      'Rule 1: a credential as an object whose proof states an @context states that same @context, as RFC 8785 writes each, and true and 1 are two JSON values: attestation_malformed, though the signature verifies over what was signed. Rule 5(m) checks the proof as VC-DI-EDDSA §3.3.2 does, which asks that the credential\'s @context start with the proof\'s, so the proof does not verify either: invalid_proof',
      [KYB, lastContextRewritten(kyb(), { '@protected': 1 }, { '@protected': true })], 'attestation_malformed', { alsoBreaks: ['invalid_proof'] }),
  ];
}

/** Rule 2: the credential lists the attestation's kind and no other, the context second, and a level. */
function kindVectors(): ConformanceVector[] {
  return [
    ruleVector('attestation-type-other-kind',
      'An attestation of type KYBCredential whose credential lists KYCCredential as its type, signed by the KYB issuer',
      'Rule 2: the credential\'s own type lists the attestation\'s type, so the label on the Card is checked against what the issuer signed; this one is attestation_malformed',
      [KYB, objectCredential(kyb({ kind: KYC, subject: { id: ENTITY_DID, verificationLevel: 'IAL2' } }))], 'attestation_malformed'),
    ruleVector('attestation-type-two-kinds',
      'A KYB credential whose type lists both KYBCredential and KYCCredential',
      'Rule 2: a credential lists one kind this version defines, not two, so it cannot meet a requirement of each; this one is attestation_malformed',
      [KYB, objectCredential(kyb({ types: ['VerifiableCredential', KYB, KYC], subject: { id: ENTITY_DID, verificationLevel: 'IAL2' } }))], 'attestation_malformed'),
    ruleVector('attestation-context-not-second',
      'A KYB credential whose @context lists another context between the base context and the attestation context',
      'Rule 2: the attestation context comes right after the base context, where no other context can give its terms another meaning; this one is attestation_malformed',
      [KYB, objectCredential(kyb({ contexts: [VC_V2, OTHER_CONTEXT, ATTESTATION_CONTEXT] }))], 'attestation_malformed'),
    ruleVector('attestation-kyc-level-not-a-level',
      'A human\'s KYC credential whose verificationLevel is "high", not IAL1, IAL2 or IAL3',
      'Rule 2: a KYC credential states its verificationLevel as one of IAL1, IAL2 and IAL3, so this one is attestation_malformed; a level it did not state as one is no reason it could not have met the requirement',
      [KYC, objectCredential(kyc({ subject: { id: PERSON.did, verificationLevel: 'high' } }))], 'attestation_malformed',
      { base: HUMAN, requirements: [kycOfEntity(false)] }),
    ruleVector('attestation-provider-not-a-string',
      'A KYB credential whose provider is the number 42',
      'Rule 2: a KYC or KYB credential that states a provider states it as a non-empty string, so this one is attestation_malformed',
      [KYB, objectCredential(kyb({ subject: { id: ENTITY_DID, provider: 42 } }))], 'attestation_malformed'),
    ruleVector('attestation-provider-empty',
      'A KYB credential from did:web:kyb.example, an issuer the requirement names whose DID document the vector does not serve, whose provider is "", the empty string',
      'Rule 2: a KYC or KYB credential that states a provider states it as a non-empty string, so this one is attestation_malformed, before its issuer is resolved, as the rules before rule 5 are',
      [KYB, unservedIssuerObject(undefined, { subject: { id: ENTITY_DID, provider: '' } })], 'attestation_malformed',
      { requirements: [unservedRequirement()], beforeResolution: true }),
  ];
}

/** Rules 3 and 4: about a party the Card binds, from an issuer trusted for that kind and party, in normal form. */
function partyAndIssuerVectors(): ConformanceVector[] {
  const misspelt = (issuerDid: string): Record<string, unknown> =>
    signed(objectDocument(kyb({ issuerDid })), KYB_ISSUER, `${issuerDid}#key-1`);
  return [
    ruleVector('attestation-subject-copied',
      'A KYB credential the trusted issuer signed about another Entity, carried on this agent\'s Card',
      'Rule 3: a credential about a party the Card is not bound to, such as one copied from another Card, does not count: attestation_subject_mismatch; it is about another party than the requirement\'s, so the requirement is attestation_required. It is about no party of the Card, and rule 4 trusts for a credential the issuers the requirements of its kind name for the party it is about, so it is untrusted_issuer too',
      [KYB, objectCredential(kyb({ subject: { id: OTHER_ENTITY, provider: 'Example KYB' } }))], 'attestation_subject_mismatch',
      { requirementCode: 'attestation_required', alsoBreaks: ['untrusted_issuer'] }),
    vector('attestation-subject-host-upper-case',
      'A KYB credential whose subject is did:web:Example.com, on the Card of the agent did:web:example.com, which a required KYB requirement asks for',
      'Rule 3: the credential is about the Card\'s id, compared as one DID, a did:web DID\'s host in any case, so it is about the Entity; it verifies and meets the requirement',
      {
        card: card(HOST_AGENT, [[KYB, objectCredential(kyb({ subject: { id: HOST_ENTITY_UPPER, provider: 'Example KYB' } }))]]),
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    vector('attestation-card-text-subject-twice',
      `An agent's Card given as its JSON text, whose KYB credential as an object states credentialSubject twice: first about ${OTHER_ENTITY}, then about the agent, the subject its issuer signed`,
      'Rules 1 and 3, and SPEC.md §7.8: a Card\'s JSON text is read keeping, of the members of one object that share a name, the lexically last, so the credential is about the agent, its proof verifies over what was signed, and it meets the requirement; a verifier that kept the first would find it about another party, and one that refused the text would refuse the Card',
      {
        card: subjectStatedTwice(card(AGENT, [[KYB, objectCredential(kyb())]]), { id: OTHER_ENTITY, provider: 'Example KYB' }),
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    vector('attestation-subject-percent-encoded',
      'A KYB credential whose subject is did:web:example.com:agents:acme%2Dpay, on the Card of the agent did:web:example.com:agents:acme-pay, which a required KYB requirement asks for',
      'Rule 3: the credential is about the Card\'s id, compared as one DID, each did:web segment decoded and written again in normal form, where "-" is written as it is, so it is about the Entity; it verifies and meets the requirement',
      {
        card: card(AGENT, [[KYB, objectCredential(kyb({ subject: { id: ENTITY_DID_PERCENT_ENCODED, provider: 'Example KYB' } }))]]),
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    ruleVector('attestation-subject-colon-encoded',
      'A KYB credential whose subject is did:web:example.com:agents%3Aacme-pay, on the Card of the agent did:web:example.com:agents:acme-pay',
      'Rule 3: a did:web DID\'s segments are split at each ":" before any is decoded, so "agents%3Aacme-pay" is one segment, written again as it is, and the subject is another DID than the Card\'s id: attestation_subject_mismatch; it is about another party than the requirement\'s, so the requirement is attestation_required. It is about no party of the Card, and rule 4 trusts for a credential the issuers the requirements of its kind name for the party it is about, so it is untrusted_issuer too',
      [KYB, objectCredential(kyb({ subject: { id: ENTITY_DID_COLON_ENCODED, provider: 'Example KYB' } }))], 'attestation_subject_mismatch',
      { requirementCode: 'attestation_required', alsoBreaks: ['untrusted_issuer'] }),
    ruleVector('attestation-kyc-about-agent',
      'A KYC credential about the agent itself, on the agent\'s Card, which a requirement of a KYC credential of the Entity asks for',
      'Rule 3: a KYC credential is about a person, and the Card\'s entityType is agent: attestation_subject_mismatch; step 3 of deciding the requirement gives attestation_required, since no KYC credential can be about an agent',
      [KYC, objectCredential(kyc({ subject: { id: ENTITY_DID, verificationLevel: 'IAL2' } }))], 'attestation_subject_mismatch',
      { requirementCode: 'attestation_required', requirements: [kycOfEntity(false)] }),
    ruleVector('attestation-kyb-about-human',
      'A KYB credential about the person itself, on the Card of a human Entity, which a requirement of a KYB credential of the Entity asks for',
      'Rule 3: a KYB credential is about an organisation, and the Card\'s entityType is human: attestation_subject_mismatch; step 3 of deciding the requirement gives attestation_required, since no KYB credential can be about a human',
      [KYB, objectCredential(kyb({ subject: { id: PERSON.did, provider: 'Example KYB' } }))], 'attestation_subject_mismatch',
      { base: HUMAN, requirementCode: 'attestation_required' }),
    ruleVector('attestation-subject-host-kelvin-sign',
      'A KYB credential whose subject is did:web:%E2%84%AAyb.example, its host opening with K (U+212A KELVIN SIGN), on the Card of the agent did:web:kyb.example',
      'Rule 3: the subject is compared with the Card\'s id as rule 4 compares an issuer, a did:web host\'s ASCII letters in either case and no other character folded, so Unicode case mapping, which writes U+212A as "k", is no part of it and the subject is another DID: attestation_subject_mismatch; the requirement is attestation_required. It is about no party of the Card, and rule 4 trusts for a credential the issuers the requirements of its kind name for the party it is about, so it is untrusted_issuer too',
      [KYB, objectCredential(kyb({ subject: { id: KELVIN_SIGN_HOST, provider: 'Example KYB' } }))], 'attestation_subject_mismatch',
      { base: KYB_HOST_AGENT, requirementCode: 'attestation_required', alsoBreaks: ['untrusted_issuer'] }),
    ruleVector('attestation-subject-not-utf8',
      'A KYB credential whose subject is did:web:example.com:agents:acme%FFpay, on the Card whose id is the same string, its last segment percent-encoding the byte FF, which is not UTF-8',
      'Rule 3: a did:web DID with a segment that decodes to bytes that are not UTF-8 has no normal form and is the same DID as none, its own spelling included, so the credential is about no party the Card is bound to: attestation_subject_mismatch; the requirement is attestation_required. It is about no party of the Card, and rule 4 trusts for a credential the issuers the requirements of its kind name for the party it is about, so it is untrusted_issuer too',
      [KYB, objectCredential(kyb({ subject: { id: NOT_UTF8_DID, provider: 'Example KYB' } }))], 'attestation_subject_mismatch',
      { base: { id: NOT_UTF8_DID, entityType: 'agent', name: 'Acme Pay Agent' }, requirementCode: 'attestation_required', alsoBreaks: ['untrusted_issuer'] }),
    ruleVector('attestation-subject-webvh-no-location',
      `A KYB credential whose subject is ${WEBVH_NO_LOCATION}, a did:webvh DID with no location after its SCID, on the Card whose id is the same string`,
      'Rule 3: a did:webvh DID with no location after its SCID has no normal form and is the same DID as none, its own spelling included, so the credential is about no party the Card is bound to: attestation_subject_mismatch; the requirement is attestation_required. It is about no party of the Card, and rule 4 trusts for a credential the issuers the requirements of its kind name for the party it is about, so it is untrusted_issuer too',
      [KYB, objectCredential(kyb({ subject: { id: WEBVH_NO_LOCATION, provider: 'Example KYB' } }))], 'attestation_subject_mismatch',
      { base: { id: WEBVH_NO_LOCATION, entityType: 'agent', name: 'Acme Pay Agent' }, requirementCode: 'attestation_required', alsoBreaks: ['untrusted_issuer'] }),
    ruleVector('attestation-issuer-other-party',
      'A KYB credential about the Entity from the issuer the relying party trusts only for the responsible party\'s KYB credential',
      'Rule 4: an issuer one requirement names is trusted only for its kind and its party, so this one is untrusted_issuer for the Entity; neither requirement is met',
      [KYB, objectCredential(kyb({ issuer: PARTY_KYB_ISSUER }))], 'untrusted_issuer',
      { base: ACCOUNTABLE, accountability: BOUND, requirementCode: 'attestation_required', requirements: [kybOfEntity(false), kybOfParty(false)] }),
    vector('attestation-issuer-not-normal-form',
      'A KYB credential whose issuer is did:web:KYB.example, the requirement naming did:web:kyb.example',
      'Rule 4: the two compare as one DID, but an issuer is trusted only spelled in normal form, its host in lower case, so this one is untrusted_issuer, before its DID is resolved; no issuer the requirement names issued it, so the requirement is attestation_required',
      {
        card: card(AGENT, [[KYB, misspelt(MISSPELT_WEB_ISSUER)]]),
        requireAttestations: [{ ...kybOfEntity(false), issuers: [NORMAL_WEB_ISSUER] }],
        expected: { attestations: [refused('untrusted_issuer')], requiredAttestations: [notMet('attestation_required')], didResolutions: 0 },
      }),
    vector('attestation-issuer-webvh-not-normal-form',
      'A KYB credential whose issuer is a did:webvh DID with its location\'s host in upper case, the requirement naming it in lower case',
      'Rule 4: a did:webvh DID keeps its SCID as written and has its location after it read as a did:web DID\'s, so the two are one DID and only the lower-case spelling is trusted: untrusted_issuer, before its log is read',
      {
        card: card(AGENT, [[KYB, misspelt(MISSPELT_WEBVH_ISSUER)]]),
        requireAttestations: [{ ...kybOfEntity(false), issuers: [NORMAL_WEBVH_ISSUER] }],
        expected: { attestations: [refused('untrusted_issuer')], requiredAttestations: [notMet('attestation_required')], didResolutions: 0 },
      }),
    vector('attestation-issuer-webvh-no-location',
      `A KYB credential whose issuer is ${WEBVH_NO_LOCATION}, a did:webvh DID with no location after its SCID, the requirement naming it spelled the same way, the vector serving a DID document for it that lists under assertionMethod the key that signed it`,
      'Rule 4: a did:webvh DID with no location after its SCID has no normal form, so it is the same DID as none, its own spelling included, and the credential is untrusted_issuer, before its DID is resolved, though a verifier that resolved it would find the key that signed it; no issuer the requirement names issued it, so the requirement is attestation_required',
      {
        card: card(AGENT, [[KYB, misspelt(WEBVH_NO_LOCATION)]]),
        requireAttestations: [{ ...kybOfEntity(false), issuers: [WEBVH_NO_LOCATION] }],
        didDocuments: {
          [WEBVH_NO_LOCATION]: {
            '@context': ['https://www.w3.org/ns/did/v1'],
            id: WEBVH_NO_LOCATION,
            verificationMethod: [{ id: `${WEBVH_NO_LOCATION}#key-1`, type: 'JsonWebKey2020', controller: WEBVH_NO_LOCATION, publicKeyJwk: ed25519Jwk(KYB_ISSUER) }],
            assertionMethod: [`${WEBVH_NO_LOCATION}#key-1`],
          },
        },
        expected: { attestations: [refused('untrusted_issuer')], requiredAttestations: [notMet('attestation_required')], didResolutions: 0 },
      }),
    vector('attestation-issuer-percent-encoded',
      'A KYB credential whose issuer is did:web:%6byb.example, its host in lower case with its "k" percent-encoded, the requirement naming did:web:kyb.example',
      'Rule 4: the two compare as one DID, each segment decoded, but an issuer is trusted only in normal form, each segment written again with its letters as they are, so this one is untrusted_issuer, before its DID is resolved, though its host has no upper-case letter; no issuer the requirement names issued it, so the requirement is attestation_required',
      {
        card: card(AGENT, [[KYB, misspelt(PERCENT_ENCODED_WEB_ISSUER)]]),
        requireAttestations: [{ ...kybOfEntity(false), issuers: [NORMAL_WEB_ISSUER] }],
        expected: { attestations: [refused('untrusted_issuer')], requiredAttestations: [notMet('attestation_required')], didResolutions: 0 },
      }),
  ];
}

/** Rule 5: the proof verifies under a key the issuer lists, before the window is read. */
function proofVectors(): ConformanceVector[] {
  // Signed by another party under its own key, and naming did:web:kyb.example, whose DID document no vector serves, as its issuer.
  const forged = (changes: Partial<CredentialSpec> = {}): Record<string, unknown> =>
    signed(objectDocument(kyb({ ...changes, issuerDid: UNSERVED_WEB_ISSUER })), FORGER);
  const unserved = { requirements: [unservedRequirement()], beforeResolution: true };
  const altered = objectCredential(kyb());
  return [
    ruleVector('attestation-forged',
      'A KYB credential naming did:web:kyb.example, an issuer the requirement names whose DID document the vector does not serve, signed by another party under its own key',
      'Rule 5: the proof\'s verificationMethod is not a key of the issuer the credential names, so it is key_not_authorized, checked before the issuer is resolved, never the code of the resolution that would fail, and the requirement takes that code',
      [KYB, forged()], 'key_not_authorized', unserved),
    ruleVector('attestation-proof-null',
      'A KYB credential as an object from did:web:kyb.example, whose DID document the vector does not serve, whose proof is null',
      'Rule 1(a) and rule 5(a): a credential that states a proof, null included, is of the object form, and its proof is held to one DataIntegrityProof of the eddsa-jcs-2022 cryptosuite, so this one is invalid_proof, before its issuer is resolved, never attestation_malformed',
      [KYB, { ...unservedIssuerObject(), proof: null }], 'invalid_proof', unserved),
    ruleVector('attestation-altered',
      'A KYB credential its issuer signed, whose provider was changed after signing',
      'Rule 5: the signature does not verify over the credential as carried, so it is invalid_proof',
      [KYB, { ...altered, credentialSubject: { id: ENTITY_DID, provider: 'Another KYB' } }], 'invalid_proof'),
    ruleVector('attestation-proof-context-unstated',
      'A KYB credential its issuer signed with the credential\'s @context as the @context of its proof configuration, as eddsa-jcs-2022 proof creation writes it, the proof then carried without its @context',
      'Rule 5(m): an eddsa-jcs-2022 proof that states no @context is checked with none in the configuration it signed (vc-di-eddsa §3.3.2), so this signature does not verify: invalid_proof, though it verifies with the credential\'s @context added, the shape SPEC.md §6.10 lets a verifier accept on a delegation or a status list during 1.x, and never on a credential a Card carries',
      [KYB, (({ proof, ...rest }) => ({ ...rest, proof: withoutMember(proof as Record<string, unknown>, '@context') }))(objectCredential(kyb()))], 'invalid_proof'),
    ruleVector('attestation-forged-expired',
      'The same forged credential naming did:web:kyb.example, whose validUntil has passed',
      'Rule 5 comes before rule 6: a credential its issuer did not sign is refused for its proof, key_not_authorized, before its issuer is resolved, and never reported as that issuer\'s credential gone out of date',
      [KYB, forged({ end: ENDED })], 'key_not_authorized',
      { ...unserved, referenceOnly: 'which of rules 5 and 6, which it breaks, gives the code is the order the reference checks the rules in' }),
    ruleVector('attestation-proof-no-purpose',
      'A KYB credential from did:web:kyb.example, an issuer the requirement names whose DID document the vector does not serve, with a proof that states no proofPurpose',
      'Rule 5: the proof is made for assertionMethod, and one made for no purpose is key_not_authorized, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedIssuerObject((proof) => withoutMember(proof, 'proofPurpose'))], 'key_not_authorized', unserved),
    // A credential of the trusted did:key issuer, so its signature verifies under the issuer's key;
    // attestation-proof-purpose-before-resolution holds the same check before resolution.
    ruleVector('attestation-proof-other-purpose',
      'A KYB credential its issuer signed with a proof whose proofPurpose is authentication',
      'Rule 5: a proof made for another purpose than assertionMethod is key_not_authorized, though its signature verifies under the issuer\'s key',
      [KYB, signed(objectDocument(kyb()), KYB_ISSUER, KYB_ISSUER.kid, (proof) => ({ ...proof, proofPurpose: 'authentication' }))], 'key_not_authorized'),
    // attestation-jwt-alg-before-resolution holds the same check before resolution.
    ruleVector('attestation-jwt-alg-not-eddsa',
      'A VC Data Model 2.0 KYB credential as a JWT whose header states the alg ES256, signed by the trusted KYB issuer\'s Ed25519 key',
      'Rule 5: a credential as a JWT is signed with the alg EdDSA or Ed25519, and another alg is invalid_proof, checked before the issuer is resolved, though the signature is one an EdDSA JWT of the same key would carry',
      [KYB, compactJwt({ alg: 'ES256', typ: 'vc+jwt', kid: KYB_ISSUER.kid }, unsignedCredential(kyb()), KYB_ISSUER)], 'invalid_proof'),
    vector('attestation-jwt-alg-ed25519',
      'An agent\'s VC Data Model 2.0 KYB credential as a JWT whose header states the alg Ed25519, signed by the trusted KYB issuer\'s Ed25519 key',
      'Rule 5: Ed25519 is the name RFC 9864 registers for the signature EdDSA names here, so the JWT verifies and meets the requirement',
      {
        card: card(AGENT, [[KYB, compactJwt({ alg: 'Ed25519', typ: 'vc+jwt', kid: KYB_ISSUER.kid }, unsignedCredential(kyb()), KYB_ISSUER)]]),
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    ruleVector('attestation-jwt-alg-before-resolution',
      'A VC Data Model 2.0 KYB credential as a JWT from did:web:kyb.example, an issuer the requirement names whose DID document the vector does not serve, its header stating the alg ES256',
      'Rule 5: a JWT\'s alg is checked before its issuer is resolved, so this one is invalid_proof, never the code of the resolution that would fail',
      [KYB, unservedIssuerJwt({ alg: 'ES256', typ: 'vc+jwt', kid: UNSERVED_WEB_ISSUER_KEY })], 'invalid_proof',
      { requirements: [unservedRequirement()], beforeResolution: true }),
    ruleVector('attestation-jwt-kid-before-resolution',
      'The same JWT from did:web:kyb.example, signed with the alg EdDSA, its header\'s kid a key of another DID',
      'Rule 5: that a JWT\'s kid is a DID URL of its issuer is checked before the issuer is resolved, so this one is key_not_authorized, never the code of the resolution that would fail',
      [KYB, unservedIssuerJwt({ alg: 'EdDSA', typ: 'vc+jwt', kid: FORGER.kid })], 'key_not_authorized',
      { requirements: [unservedRequirement()], beforeResolution: true }),
    ...jwtBeforeResolutionVectors(),
    ...objectBeforeResolutionVectors(),
    ...createdVectors(),
    ...proofSetVectors(),
    ...issuerDocumentVectors(),
  ];
}

/**
 * Rule 5: an object proof's `created`, when it states one, is an RFC 3339 date-time with its offset
 * from UTC, checked before the issuer is resolved.
 */
function createdVectors(): ConformanceVector[] {
  const createdAt = (created: string): Record<string, unknown> =>
    signed(objectDocument(kyb()), KYB_ISSUER, KYB_ISSUER.kid, (proof) => ({ ...proof, created }));
  return [
    ruleVector('attestation-proof-created-date-only',
      'A KYB credential from did:web:kyb.example, an issuer the requirement names whose DID document the vector does not serve, with a proof whose created is "2026-01-01", a date with no time',
      'Rule 5: a proof\'s created is a date-time with its offset from UTC, as VC Data Integrity §2.1 requires, so this one is invalid_proof, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, created: '2026-01-01' }))], 'invalid_proof',
      { requirements: [unservedRequirement()], beforeResolution: true }),
    // A credential of the trusted did:key issuer, so its signature verifies under the issuer's key;
    // attestation-proof-created-before-resolution holds the same created before resolution.
    ruleVector('attestation-proof-created-no-offset',
      'A KYB credential its issuer signed with a proof whose created is "2026-01-01T00:00:00", a date-time with no offset from UTC',
      'Rule 5: a date-time with no offset names no single instant, so this one is invalid_proof, checked before the issuer is resolved, though its signature verifies',
      [KYB, createdAt('2026-01-01T00:00:00')], 'invalid_proof'),
    ruleVector('attestation-proof-created-before-resolution',
      'A KYB credential as an object from did:web:kyb.example, an issuer the requirement names whose DID document the vector does not serve, its proof\'s created "2026-01-01T00:00:00", a date-time with no offset from UTC',
      'Rule 5: that a proof\'s created is a date is checked before the issuer is resolved, so this one is invalid_proof, never the code of the resolution that would fail',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, created: '2026-01-01T00:00:00' }))], 'invalid_proof',
      { requirements: [unservedRequirement()], beforeResolution: true }),
    vector('attestation-proof-created-offset',
      'An agent\'s KYB credential its issuer signed with a proof whose created is "2026-01-01T09:00:00+09:00", a date-time at an offset from UTC other than Z',
      'Rule 5: a date-time states its offset as Z or as hours and minutes, so this created is a date, and the credential verifies and meets the requirement',
      {
        card: card(AGENT, [[KYB, createdAt('2026-01-01T09:00:00+09:00')]]),
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    ruleVector('attestation-proof-created-lower-case',
      'A KYB credential its issuer signed with a proof whose created is "2026-01-01t00:00:00z", its T and Z in lower case',
      'Rule 5: a proof\'s created is an xsd:dateTimeStamp, as VC Data Integrity §2.1 requires, which writes its T and Z in upper case, and verifying an eddsa-jcs-2022 proof raises an error for any other (VC-DI-EDDSA §3.3.5 step 3), so this one is invalid_proof, checked before the issuer is resolved, though its signature verifies',
      [KYB, createdAt('2026-01-01t00:00:00z')], 'invalid_proof'),
  ];
}

/** `did:key:z` and the base58btc of `header` and `key`, a did:key of the multicodec `header` names. */
const didKeyOf = (header: readonly number[], key: readonly number[]): string => `did:key:z${base58Encode(new Uint8Array([...header, ...key]))}`;

/** The P-256 key {@link P256_JWK} states, compressed (SEC 1 §2.3.3): its x, after 2 for an even y or 3 for an odd one. */
function p256Compressed(): number[] {
  const y = Buffer.from(P256_JWK.y, 'base64url');
  return [(y[y.length - 1]! & 1) === 1 ? 3 : 2, ...Buffer.from(P256_JWK.x, 'base64url')];
}

/**
 * Rule 5(a): a proof set, of which a Verifier reads each `DataIntegrityProof` of the
 * `eddsa-jcs-2022` cryptosuite and no other, as VC Data Integrity 1.0 §4.5 lets a verifier verify a
 * subset of a proof set, so an issuer may add a proof of another suite, such as a post-quantum one,
 * and the credential still verifies; each proof it reads must verify, and where several fail, the
 * check the rule names first decides, whatever the order of the set.
 */
function proofSetVectors(): ConformanceVector[] {
  const document = objectDocument(kyb());
  const proofOf = (configure: (proof: Record<string, unknown>) => Record<string, unknown> = (proof) => proof): Record<string, unknown> =>
    signed(document, KYB_ISSUER, KYB_ISSUER.kid, configure).proof;
  const first = proofOf();
  const second = proofOf((proof) => ({ ...proof, created: '2026-01-02T00:00:00Z' }));
  const withSet = (proofs: unknown[]): Record<string, unknown> => ({ ...document, proof: proofs });
  // A proof of a suite this version does not define, each member of which a read would refuse.
  const otherSuite = {
    type: 'DataIntegrityProof',
    cryptosuite: 'ecdsa-rdfc-2019',
    created: 'yesterday',
    expires: ENDED,
    verificationMethod: FORGER.kid,
    proofPurpose: 'authentication',
    '@context': [VC_V2],
    proofValue: 'z1111',
  };
  const forged = { ...second, proofValue: first.proofValue };
  const unlisted = { ...first, verificationMethod: `${KYB_ISSUER.did}#another-key` };
  const unservedDocument = objectDocument(kyb({ issuerDid: UNSERVED_WEB_ISSUER }));
  const unservedProof = (configure: (proof: Record<string, unknown>) => Record<string, unknown> = (proof) => proof): Record<string, unknown> =>
    signed(unservedDocument, KYB_ISSUER, UNSERVED_WEB_ISSUER_KEY, configure).proof;
  const unservedSet = (proofs: unknown[]): Record<string, unknown> => ({ ...unservedDocument, proof: proofs });
  const unserved = { requirements: [unservedRequirement()], beforeResolution: true };
  const otherPurpose = unservedProof((proof) => ({ ...proof, proofPurpose: 'authentication' }));
  const shortSignature = { ...unservedProof(), proofValue: 'z1111' };
  const verifies = (id: string, description: string, reason: string, vc: Record<string, unknown>): ConformanceVector =>
    vector(id, description, reason, {
      card: card(AGENT, [[KYB, vc]]),
      requireAttestations: [kybOfEntity()],
      expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
    });
  return [
    verifies('attestation-proof-set-of-one',
      'An agent\'s KYB credential whose proof is a proof set of one eddsa-jcs-2022 proof its issuer made',
      'Rule 5(a): a credential carries its eddsa-jcs-2022 proof as one object or as a member of a proof set, an array of objects, so this one verifies and meets the requirement',
      withSet([first])),
    verifies('attestation-proof-set-two',
      'An agent\'s KYB credential whose proof is a proof set of two eddsa-jcs-2022 proofs its issuer made under its key, created a day apart',
      'Rule 5(a): a Verifier reads each eddsa-jcs-2022 proof of the set, resolving the issuer once, and each verifies, so the credential verifies and meets the requirement',
      withSet([first, second])),
    verifies('attestation-proof-set-other-suite',
      'An agent\'s KYB credential whose proof set holds a proof of the cryptosuite ecdsa-rdfc-2019, under a key of another DID, made for authentication, its created not a date, its expires passed, its @context another and its proofValue no signature, then its issuer\'s eddsa-jcs-2022 proof',
      'Rule 5(a): a Verifier reads each eddsa-jcs-2022 proof and no other, as VC Data Integrity 1.0 §4.5 lets it verify a subset of a proof set, so an issuer may add a proof of a suite this version does not define, such as a post-quantum one; no rule reads the other proof, rule 1(j) and rule 6 included, so the credential verifies and meets the requirement',
      withSet([otherSuite, first])),
    ruleVector('attestation-proof-set-only-other-suite',
      'A KYB credential from did:web:kyb.example, an issuer the requirement names whose DID document the vector does not serve, whose proof set holds only a proof of the cryptosuite ecdsa-rdfc-2019',
      'Rule 5(a): a credential carries at least one eddsa-jcs-2022 proof, so this one is invalid_proof, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedSet([otherSuite])], 'invalid_proof', unserved),
    ruleVector('attestation-proof-set-empty',
      'The same credential from did:web:kyb.example, its proof an empty array',
      'Rule 5(a): an empty proof set holds no eddsa-jcs-2022 proof, so this one is invalid_proof, checked before the issuer is resolved',
      [KYB, unservedSet([])], 'invalid_proof', unserved),
    ruleVector('attestation-proof-set-member-not-object',
      'The same credential from did:web:kyb.example, its proof set holding its issuer\'s eddsa-jcs-2022 proof and the string "z1111"',
      'Rule 5(a): a proof set is an array of objects, as VC Data Integrity 1.0 §2.1 writes one, so a member that is not an object makes this one invalid_proof, checked before the issuer is resolved, though its eddsa-jcs-2022 proof would pass every check before resolution',
      [KYB, unservedSet([unservedProof(), 'z1111'])], 'invalid_proof', unserved),
    ruleVector('attestation-proof-set-before-resolution',
      'The same credential from did:web:kyb.example, its proof set holding a well-formed eddsa-jcs-2022 proof, then one whose created is "2026-01-01T00:00:00", a date-time with no offset from UTC',
      'Rule 5: the checks that need no DID document are made for each proof the Verifier reads before it resolves the issuer, so the second proof\'s created makes this one invalid_proof, never the code of the resolution that would fail',
      [KYB, unservedSet([unservedProof(), unservedProof((proof) => ({ ...proof, created: '2026-01-01T00:00:00' }))])], 'invalid_proof', unserved),
    ruleVector('attestation-proof-set-first-check-decides',
      'The same credential from did:web:kyb.example, its proof set holding a proof whose proofValue is "z1111", no 64-byte signature, then one made for authentication',
      'Rule 5(a): where more than one proof the Verifier reads fails, the check rule 5 names first decides, (b) before (d), whatever the order of the set, which VC Data Integrity reads as unordered, so this one is key_not_authorized, never invalid_proof, checked before the issuer is resolved',
      [KYB, unservedSet([shortSignature, otherPurpose])], 'key_not_authorized', { ...unserved, referenceOnly: RULE5_ORDER }),
    ruleVector('attestation-proof-set-first-check-decides-reversed',
      'The same two proofs of did:web:kyb.example in the other order, the one made for authentication first',
      'Rule 5(a): the check rule 5 names first decides whatever the order of the set, so this one is key_not_authorized too, never invalid_proof',
      [KYB, unservedSet([otherPurpose, shortSignature])], 'key_not_authorized', { ...unserved, referenceOnly: RULE5_ORDER }),
    ruleVector('attestation-proof-set-one-fails',
      'A KYB credential whose proof set holds its issuer\'s eddsa-jcs-2022 proof, then one whose proofValue is the first\'s signature, which does not verify over the second\'s configuration',
      'Rule 5(a): each eddsa-jcs-2022 proof the Verifier reads must verify, so one that does not makes the credential invalid_proof, though the other verifies',
      [KYB, withSet([first, forged])], 'invalid_proof'),
    ruleVector('attestation-proof-set-key-before-signature',
      'A KYB credential whose proof set holds a proof whose signature does not verify, then one under a key its issuer\'s DID document does not list',
      'Rule 5(a): the check rule 5 names first decides, (k) before (m), whatever the order of the set, so this one is key_not_authorized, never invalid_proof',
      [KYB, withSet([forged, unlisted])], 'key_not_authorized', { referenceOnly: RULE5_ORDER }),
    ruleVector('attestation-proof-set-key-before-signature-reversed',
      'The same two proofs in the other order, the one under a key the document does not list first',
      'Rule 5(a): the check rule 5 names first decides whatever the order of the set, so this one is key_not_authorized too, never invalid_proof',
      [KYB, withSet([unlisted, forged])], 'key_not_authorized', { referenceOnly: RULE5_ORDER }),
    ruleVector('attestation-proof-set-context-appended',
      'A KYB credential whose proof set holds its issuer\'s eddsa-jcs-2022 proof over the credential, then one its issuer made over it without the attestation context, stating only the base context as its @context',
      'Rule 1(j): each proof rule 5(a) reads that states an @context states the credential\'s own, since a proof that states a shorter one does not sign the context the credential lists past it, so this one is attestation_malformed, though both signatures verify',
      [KYB, withSet([first, signed({ ...document, '@context': [VC_V2] }, KYB_ISSUER).proof])], 'attestation_malformed'),
    ruleVector('attestation-proof-set-expires',
      'A KYB credential whose proof set holds its issuer\'s eddsa-jcs-2022 proof, then another whose expires has passed',
      'Rule 6: the expires of each proof rule 5(a) reads is an end of the window, so the earliest of them has passed and this one is attestation_expired, though both signatures verify',
      [KYB, withSet([first, proofOf((proof) => ({ ...proof, expires: ENDED }))])], 'attestation_expired'),
  ];
}

/**
 * Appendix D.6: did:key DIDs that do not decode to an Ed25519 public key, each named as the issuer
 * of a KYB credential the requirement trusts it for. Each is refused as `did_invalid` from the DID
 * alone, whatever a resolver answers for it, so none is ever `did_unavailable`, and no resolver is
 * asked.
 */
function didKeyIssuerVectors(): ConformanceVector[] {
  const ed25519 = [0xed, 0x01];
  const key = [...Buffer.from(KYB_ISSUER.publicKey, 'base64')];
  const wellFormed = didKeyOf(ed25519, key);
  const cases: [string, string, string][] = [
    ['p256', didKeyOf([0x80, 0x24], p256Compressed()), 'a P-256 key, the multicodec header 0x80 0x24 and 33 bytes'],
    ['x25519', didKeyOf([0xec, 0x01], key), 'an X25519 key, the multicodec header 0xec 0x01 and 32 bytes'],
    ['ed25519-short', didKeyOf(ed25519, key.slice(0, 31)), 'the Ed25519 multicodec header 0xed 0x01 and 31 bytes'],
    ['ed25519-long', didKeyOf(ed25519, [...key, 0]), 'the Ed25519 multicodec header 0xed 0x01 and 33 bytes'],
    ['not-base58', `${wellFormed.slice(0, -1)}0`, 'an Ed25519 did:key with its last character 0, which base58btc does not use'],
    ['not-base58btc', `did:key:u${Buffer.from([...ed25519, ...key]).toString('base64url')}`, 'the multibase base64url (u) of the Ed25519 header and the issuer\'s key, not base58btc (z)'],
  ];
  return cases.flatMap(([name, did, what]) => {
    const kid = `${did}#${did.slice('did:key:'.length)}`;
    const options = { requirements: [{ ...kybOfEntity(false), issuers: [did] }], beforeResolution: true };
    const reason = 'Appendix D.6: a did:key names its key in itself, so one that does not decode to an Ed25519 public key has no document any resolver could find and is did_invalid, from the DID alone and whatever a resolver answers, never did_unavailable; the requirement takes its code';
    return [
      ruleVector(`attestation-issuer-did-key-${name}`,
        `A KYB credential from ${did}, ${what}, which the requirement names, its proof naming ${kid}`,
        reason, [KYB, signed(objectDocument(kyb({ issuerDid: did })), KYB_ISSUER, kid)], 'did_invalid', options),
      ...(name === 'p256' || name === 'not-base58'
        ? [ruleVector(`attestation-jwt-issuer-did-key-${name}`,
            `The same KYB credential as a JWT, its kid ${kid}`,
            reason, [KYB, compactJwt({ alg: 'EdDSA', typ: 'vc+jwt', kid }, unsignedCredential(kyb({ issuerDid: did })), KYB_ISSUER)], 'did_invalid', options)]
        : []),
    ];
  });
}

/** `party`'s public key as an Ed25519 JWK. */
const ed25519Jwk = (key: KeyedParty): Record<string, unknown> => ({ kty: 'OKP', crv: 'Ed25519', x: base64url(key.publicKey) });

/**
 * The DID document of {@link SERVED_WEB_ISSUER}: `keys`, each a fragment and the JWK it lists, its
 * verification methods in that order, `assertionMethod` the fragments it names in its order, and
 * `authentication` those it names.
 */
function servedIssuerDocument(
  keys: readonly [string, Record<string, unknown>][],
  assertionMethod: readonly string[],
  authentication: readonly string[] = [],
): Record<string, Record<string, unknown>> {
  const id = (fragment: string): string => `${SERVED_WEB_ISSUER}#${fragment}`;
  return {
    [SERVED_WEB_ISSUER]: {
      '@context': ['https://www.w3.org/ns/did/v1'],
      id: SERVED_WEB_ISSUER,
      verificationMethod: keys.map(([fragment, publicKeyJwk]) => ({ id: id(fragment), type: 'JsonWebKey2020', controller: SERVED_WEB_ISSUER, publicKeyJwk })),
      assertionMethod: assertionMethod.map(id),
      ...(authentication.length > 0 ? { authentication: authentication.map(id) } : {}),
    },
  };
}

/**
 * The DID document of {@link SERVED_WEB_ISSUER} with one key, `key-1`, listed under
 * `assertionMethod`, a verification method of `type` that states its key in `members`, in whatever
 * form they give it.
 */
function servedIssuerKeyMembers(members: Record<string, unknown>, type = 'Multikey'): Record<string, Record<string, unknown>> {
  const key = `${SERVED_WEB_ISSUER}#key-1`;
  return {
    [SERVED_WEB_ISSUER]: {
      '@context': ['https://www.w3.org/ns/did/v1'],
      id: SERVED_WEB_ISSUER,
      verificationMethod: [{ id: key, type, controller: SERVED_WEB_ISSUER, ...members }],
      assertionMethod: [key],
    },
  };
}

/** `party`'s 32-byte Ed25519 public key. */
const keyBytes = (key: KeyedParty): Uint8Array => new Uint8Array(Buffer.from(key.publicKey, 'base64'));

/** `bytes` as an Ed25519 Multikey (W3C Controlled Identifiers v1.0 §2.2.2): `z`, then base58btc of `0xed 0x01` and the key. */
const multikey = (bytes: Uint8Array): string => `z${base58Encode(new Uint8Array([0xed, 0x01, ...bytes]))}`;

/**
 * The spellings of `key`'s `x` other than the one RFC 7515 §2 writes, each of the same 32 bytes, by
 * the name of its vector: a bit set past the last byte, which RFC 4648 §3.5 has an encoder leave
 * zero; `=` padding; the standard alphabet's `+` and `/` for `-` and `_`; and a space inside it.
 */
function otherSpellingsOfX(key: KeyedParty): [string, string, string][] {
  const x = base64url(key.publicKey);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const standard = x.replace(/-/g, '+').replace(/_/g, '/');
  if (standard === x) throw new Error('the key\'s x has no character the standard alphabet spells otherwise');
  return [
    ['spare-bit', 'a bit set past its last byte', `${x.slice(0, -1)}${alphabet[alphabet.indexOf(x.slice(-1)) | 1]}`],
    ['padded', 'its = padding', `${x}=`],
    ['standard-alphabet', 'the standard alphabet\'s + and / for - and _', standard],
    ['space', 'a space inside it', `${x.slice(0, 21)} ${x.slice(21)}`],
  ];
}

/** A status list of {@link SERVED_WEB_ISSUER}'s the vectors serve, whose signer's key the vector states. */
const SERVED_LIST_URL = 'https://attestations.example/credentials/status/1';

/** RFC 7517 Appendix A.1's example P-256 public key: a usable key, but not an Ed25519 one. */
const P256_JWK = { kty: 'EC', crv: 'P-256', x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU', y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0' };

/**
 * The Ed25519 identity point, a key of small order, as a JWK. Under it the signature whose R is the
 * identity and whose S is 0 meets the verification equation of RFC 8032 for every message.
 */
const SMALL_ORDER_JWK = { kty: 'OKP', crv: 'Ed25519', x: Buffer.from([1, ...new Array<number>(31).fill(0)]).toString('base64url') };

/**
 * The identity point in its non-canonical encoding, y = p + 1 = 2^255 - 18: a key of small order that
 * a verifier listing only canonical encodings would take as usable.
 */
const SMALL_ORDER_NON_CANONICAL_JWK = { kty: 'OKP', crv: 'Ed25519', x: Buffer.from([0xee, ...new Array<number>(30).fill(0xff), 0x7f]).toString('base64url') };

/** Thirty-two bytes that encode no point of the curve: y = 2, for which x^2 has no square root modulo p. */
const NO_POINT_JWK = { kty: 'OKP', crv: 'Ed25519', x: Buffer.from([2, ...new Array<number>(31).fill(0)]).toString('base64url') };

/** `document` with an eddsa-jcs-2022 proof under `verificationMethod` whose signature is R = identity, S = 0. */
function signedUnderSmallOrderKey(document: Record<string, unknown>, verificationMethod: string): Record<string, unknown> {
  const proof = { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022', created: SIGNED_AT, verificationMethod, proofPurpose: 'assertionMethod', '@context': document['@context'] };
  const signature = new Uint8Array([1, ...new Array<number>(63).fill(0)]);
  return { ...document, proof: { ...proof, proofValue: `z${base58Encode(signature)}` } };
}

/**
 * `payload` as a compact JWT under `header` whose signature is R = identity, S = 0, made with no
 * private key: under a key of small order it meets the verification equation for every message.
 */
function jwtUnderSmallOrderKey(header: Record<string, unknown>, payload: Record<string, unknown>): string {
  const part = (value: unknown): string => Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
  return `${part(header)}.${part(payload)}.${Buffer.from([1, ...new Array<number>(63).fill(0)]).toString('base64url')}`;
}

/**
 * Rule 5 under an issuer whose DID document the vector serves: the key a JWT with no `kid` is
 * verified under, a key listed only for authentication, a listed key that is not a usable Ed25519
 * key, and an issuer whose document is not served.
 */
/**
 * A KYB credential of {@link SERVED_WEB_ISSUER}'s with a revocation entry at an index whose bit is
 * clear in the list at {@link SERVED_LIST_URL}, which the issuer signs under `key-9`, a key its DID
 * document lists under `assertionMethod` and states in `members`; `list` signs the list another way.
 */
function listSignerInput(
  members: Record<string, unknown>,
  list: (document: Record<string, unknown>, verificationMethod: string) => Record<string, unknown> = (document, method) => signed(document, WEB_ISSUER_KEY, method),
): { attestation: Attestation; didDocuments: Record<string, unknown>; statusLists: Record<string, unknown> } {
  const document = servedIssuerDocument([['key-1', ed25519Jwk(WEB_ISSUER_KEY)]], ['key-1'])[SERVED_WEB_ISSUER]!;
  const listKey = `${SERVED_WEB_ISSUER}#key-9`;
  const credential = unsignedCredential(kyb({ issuerDid: SERVED_WEB_ISSUER, status: [statusEntry('revocation', SERVED_LIST_URL, EXAMPLE_REVOCATION_INDEX)] }));
  return {
    attestation: [KYB, signed(credential, WEB_ISSUER_KEY, `${SERVED_WEB_ISSUER}#key-1`)],
    didDocuments: {
      [SERVED_WEB_ISSUER]: {
        ...document,
        verificationMethod: [...(document.verificationMethod as unknown[]), { id: listKey, type: methodType(members), controller: SERVED_WEB_ISSUER, ...members }],
        assertionMethod: [...(document.assertionMethod as unknown[]), listKey],
      },
    },
    statusLists: { [SERVED_LIST_URL]: list(unsignedStatusList(SERVED_LIST_URL, 'revocation', [], SERVED_WEB_ISSUER), listKey) },
  };
}

/** The type of a verification method that states its key in `members`, which rule 5(l) does not read. */
const methodType = (members: Record<string, unknown>): string =>
  'publicKeyJwk' in members ? 'JsonWebKey2020' : 'publicKeyBase58' in members ? 'Ed25519VerificationKey2018' : 'Multikey';

/** Appendix D.6: a status list's signer's key is read, and held to a usable Ed25519 key, as rule 5(l) holds a credential's. */
function listSignerVectors(requirements: EntityCardRequirement[]): ConformanceVector[] {
  const smallOrder = listSignerInput({ publicKeyJwk: SMALL_ORDER_JWK }, signedUnderSmallOrderKey);
  const noHeader = listSignerInput({ publicKeyMultibase: `z${base58Encode(keyBytes(WEB_ISSUER_KEY))}` });
  const base58 = listSignerInput({ publicKeyBase58: base58Encode(keyBytes(WEB_ISSUER_KEY)) });
  return [
    ruleVector('attestation-status-list-signer-key-small-order',
      `A KYB credential from did:web:attestations.example with a revocation entry whose bit is clear in the list at ${SERVED_LIST_URL}, its issuer's list, whose proof names a key the issuer's DID document lists under assertionMethod, the Ed25519 identity point, its signature R = identity, S = 0, which no private key made`,
      'Appendix D.6: a list whose proof names a key that is not a usable Ed25519 key, as rule 5(l) reads one, is refused as did_invalid, not as a list whose proof does not verify, since under that key the forged signature verifies, so a verifier that skipped the check would read the list\'s clear bit as the issuer\'s',
      smallOrder.attestation, 'did_invalid', { requirements, didDocuments: smallOrder.didDocuments, statusLists: smallOrder.statusLists }),
    ruleVector('attestation-status-list-signer-multibase-no-header',
      'The same credential, its issuer\'s list signed under a key its DID document states as a publicKeyMultibase with no Multikey header, the key that signed the list',
      'Appendix D.6 and rule 5(l): a list\'s signer\'s publicKeyMultibase is a Multikey, so 32 bytes without its header state no Ed25519 key and the list is did_invalid, though its signature verifies under those bytes',
      noHeader.attestation, 'did_invalid', { requirements, didDocuments: noHeader.didDocuments, statusLists: noHeader.statusLists }),
    vector('attestation-status-list-signer-base58',
      'The same credential, its issuer\'s list signed under a key its DID document states as a publicKeyBase58',
      'Appendix D.6 and rule 5(l): a list\'s signer\'s publicKeyBase58 is the key alone in base58btc, so the list verifies, the entry\'s bit is clear, and the credential meets the requirement',
      {
        card: card(AGENT, [base58.attestation]),
        didDocuments: base58.didDocuments,
        statusLists: base58.statusLists,
        requireAttestations: requirements,
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    ...otherSpellingsOfX(WEB_ISSUER_KEY).map(([name, spelling, x]) => {
      const input = listSignerInput({ publicKeyJwk: { ...ed25519Jwk(WEB_ISSUER_KEY), x } });
      return ruleVector(`attestation-status-list-signer-x-${name}`,
        `The same credential, its issuer's list signed under a key its DID document states as a publicKeyJwk whose x is the key's bytes with ${spelling}`,
        'Appendix D.6 and rule 5(l): a JWK\'s x is base64url as RFC 7515 §2 writes it, with no set bits past its last byte, so any other spelling of the key gives no key and the list is did_invalid, though the bytes it spells are the key that signed the list',
        input.attestation, 'did_invalid', { requirements, didDocuments: input.didDocuments, statusLists: input.statusLists });
    }),
  ];
}

/**
 * Rule 5(k) and Appendix D.6: the issuer's DID document is held to being a document of the DID,
 * whatever resolver read it (`did_invalid`), and the key the proof names to a conforming method of
 * the issuer's, listed under `assertionMethod` and named by one method alone (`key_not_authorized`).
 */
function documentFaultVectors(
  served: { requirements: EntityCardRequirement[] },
  credential: () => Record<string, unknown>,
  noKid: Record<string, unknown>,
): ConformanceVector[] {
  const key = `${SERVED_WEB_ISSUER}#key-1`;
  const OTHER = 'did:web:other.example';
  type Document = Record<string, unknown> & { verificationMethod: Record<string, unknown>[] };
  const faults: [string, string, (document: Document) => void, string, string, ('object' | 'jwt' | 'jwt-no-kid')[]][] = [
    ['issuer-document-other-id', `whose id is ${OTHER}`, (d) => { d.id = OTHER; },
      'Appendix D.6: what was read is not a document of the DID when its id is another DID, whatever resolver read it, so the credential is did_invalid', 'did_invalid', ['object', 'jwt']],
    ['issuer-document-method-no-type', 'whose verification method key-1 states no type', (d) => { delete d.verificationMethod[0]!.type; },
      'Appendix D.6: a document whose verificationMethod lists a method with no type is not a document of the DID, so the credential is did_invalid', 'did_invalid', ['object']],
    ['issuer-document-controller-array', 'whose verification method key-1 states its controller as a list of the issuer\'s DID', (d) => { d.verificationMethod[0]!.controller = [SERVED_WEB_ISSUER]; },
      'Appendix D.6: a method whose controller is not a non-empty string does not conform, so the document is not a document of the DID and the credential is did_invalid', 'did_invalid', ['object']],
    ['issuer-document-other-method-no-type', 'that also lists a verification method key-2, which states no type and which the proof does not name', (d) => {
      d.verificationMethod.push({ id: `${SERVED_WEB_ISSUER}#key-2`, controller: SERVED_WEB_ISSUER, publicKeyJwk: ed25519Jwk(WEB_ISSUER_SECOND_KEY) });
    }, 'Appendix D.6: a document is held to every method its verificationMethod lists, so one that does not conform makes it no document of the DID and the credential did_invalid, though the key the proof names conforms', 'did_invalid', ['object', 'jwt']],
    ['issuer-document-methods-not-a-list', 'whose verificationMethod is the method key-1 itself, not a list of it', (d) => { (d as Record<string, unknown>).verificationMethod = d.verificationMethod[0]; },
      'Appendix D.6: a verificationMethod that is not a list of conforming methods makes the document no document of the DID, so the credential is did_invalid', 'did_invalid', ['object']],
    ['issuer-document-assertion-method-string', 'whose assertionMethod is the id of key-1 as a string, not a list of it', (d) => { d.assertionMethod = key; },
      'Appendix D.6: each verification relationship a document states is a set, so a list, and one that is not makes the document no document of the DID, so the credential is did_invalid, though the string it states is the id of the key that signed it', 'did_invalid', ['object', 'jwt-no-kid']],
    ['issuer-document-assertion-method-one-object', 'that lists no verificationMethod and embeds the method key-1 under assertionMethod as one object, not a list of it', (d) => {
      (d as Record<string, unknown>).assertionMethod = d.verificationMethod[0];
      d.verificationMethod = [];
    }, 'Appendix D.6: each verification relationship a document states is a set, so a list, and one object is none, so the document is no document of the DID and the credential is did_invalid, though a verifier that read the object as a list of it would find the key that signed it', 'did_invalid', ['object']],
    ['issuer-document-assertion-method-empty', 'whose assertionMethod is an empty list', (d) => { d.assertionMethod = []; },
      'Appendix D.6 and rule 5(k): an empty list, which CID does not allow, is read as a list that names no key, so the document is one of the DID, and with no key under assertionMethod the credential is key_not_authorized, never did_invalid', 'key_not_authorized', ['object', 'jwt-no-kid']],
    ['issuer-document-key-agreement-not-a-list', 'whose keyAgreement, a relationship the proof does not name, is the id of key-1 as a string, not a list of it', (d) => { d.keyAgreement = key; },
      'Appendix D.6: a document is held to every verification relationship it states, so a keyAgreement that is not a list makes it no document of the DID and the credential did_invalid, though the assertionMethod the proof names is a list that lists its key', 'did_invalid', ['object']],
    ['key-controller-other-did', `whose verification method key-1 names ${OTHER} as its controller`, (d) => { d.verificationMethod[0]!.controller = OTHER; },
      'Rule 5(k): the key is a conforming method whose controller is the issuer\'s DID, so a key another DID controls is key_not_authorized, though its signature verifies', 'key_not_authorized', ['object', 'jwt']],
    ['key-duplicate-id', 'that lists the method key-1 twice in its verificationMethod', (d) => { d.verificationMethod.push({ ...d.verificationMethod[0]! }); },
      'Rule 5(k): an id more than one method has names no method, even where each is the same, so the credential is key_not_authorized', 'key_not_authorized', ['object']],
    ['key-embedded-and-listed', 'that lists the method key-1 in its verificationMethod and embeds the same method under assertionMethod', (d) => { d.assertionMethod = [{ ...d.verificationMethod[0]! }]; },
      'Rule 5(k): the key is looked for among the methods in verificationMethod and those assertionMethod embeds, so one in both is an id two methods have, which names no method, and the credential is key_not_authorized', 'key_not_authorized', ['object']],
    ['key-embedded-no-type', 'that embeds the method key-1 under assertionMethod with no type, and lists no verificationMethod', (d) => {
      const { type: _type, ...untyped } = d.verificationMethod[0]!;
      d.verificationMethod = [];
      d.assertionMethod = [untyped];
    }, 'Rule 5(k): a method assertionMethod embeds is held to conforming as the key, and it is not the document\'s fault (Appendix D.6), so one with no type names no key and the credential is key_not_authorized', 'key_not_authorized', ['object']],
    ['key-other-relationship-embeds', 'that embeds the method key-1 under authentication alone and lists "#key-1" under assertionMethod by reference', (d) => {
      d.authentication = [{ ...d.verificationMethod[0]! }];
      d.verificationMethod = [];
      d.assertionMethod = ['#key-1'];
    }, 'Rule 5(k): the key is never looked for among the methods another relationship embeds, so a reference under assertionMethod to a method authentication alone embeds names no key, and the credential is key_not_authorized', 'key_not_authorized', ['object']],
  ];
  return faults.flatMap(([name, document, fault, reason, code, forms]) => {
    const didDocuments = servedIssuerDocument([['key-1', ed25519Jwk(WEB_ISSUER_KEY)]], ['key-1']);
    fault(didDocuments[SERVED_WEB_ISSUER] as Document);
    return forms.map((form) => form === 'object'
      ? ruleVector(`attestation-${name}`,
        `A KYB credential from did:web:attestations.example whose proof names key-1, signed under it, the DID document served for the issuer one ${document}`,
        reason, [KYB, signed(credential(), WEB_ISSUER_KEY, key)], code, { ...served, didDocuments })
      : form === 'jwt'
        ? ruleVector(`attestation-jwt-${name}`,
          `The same credential as a JWT whose kid names key-1, the DID document served for the issuer one ${document}`,
          `${reason}, for a credential as a JWT as for one as an object`, [KYB, compactJwt({ ...noKid, kid: key }, credential(), WEB_ISSUER_KEY)], code, { ...served, didDocuments })
        : ruleVector(`attestation-jwt-no-kid-${name}`,
          `The same credential as a JWT whose header states no kid, so it is verified under the first key assertionMethod lists, signed under key-1, the DID document served for the issuer one ${document}`,
          `${reason}, for a credential as a JWT whose header names no key as for one as an object, and never the code of a key a verifier finds by reading the string as a list of its characters`, [KYB, compactJwt(noKid, credential(), WEB_ISSUER_KEY)], code, { ...served, didDocuments }));
  });
}

function issuerDocumentVectors(): ConformanceVector[] {
  const served = { requirements: [{ ...kybOfEntity(false), issuers: [SERVED_WEB_ISSUER] }] };
  const credential = (): Record<string, unknown> => unsignedCredential(kyb({ issuerDid: SERVED_WEB_ISSUER }));
  // The second key is listed first among the verification methods, and second under assertionMethod.
  const twoKeys = servedIssuerDocument([['key-2', ed25519Jwk(WEB_ISSUER_SECOND_KEY)], ['key-1', ed25519Jwk(WEB_ISSUER_KEY)]], ['key-1', 'key-2']);
  const noKid = { alg: 'EdDSA', typ: 'vc+jwt' };
  return [
    vector('attestation-jwt-no-kid',
      'An agent\'s KYB credential as a JWT from did:web:attestations.example whose header states no kid, signed under the first key its DID document lists under assertionMethod, which the document lists second among its verification methods',
      'Rule 5: a JWT whose header states no kid is verified under the first key its issuer\'s DID document lists under assertionMethod, not the first verification method, so it verifies and meets the requirement',
      {
        card: card(AGENT, [[KYB, compactJwt(noKid, credential(), WEB_ISSUER_KEY)]]),
        didDocuments: twoKeys,
        requireAttestations: [{ ...kybOfEntity(), issuers: [SERVED_WEB_ISSUER] }],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    ruleVector('attestation-jwt-no-kid-second-key',
      'The same JWT signed under the second key the document lists under assertionMethod',
      'Rule 5: a JWT with no kid is verified under the first assertionMethod key alone, not under whichever listed key verifies it, so this one is invalid_proof',
      [KYB, compactJwt(noKid, credential(), WEB_ISSUER_SECOND_KEY)], 'invalid_proof', { ...served, didDocuments: twoKeys }),
    vector('attestation-jwt-kid-fragment-alone',
      'An agent\'s KYB credential as a JWT from did:web:attestations.example whose header\'s kid is "#key-2", a fragment alone, signed under the second key its DID document lists under assertionMethod',
      'Rule 5: a JWT\'s kid may be "#" and a fragment alone, which names the key of that fragment in its issuer\'s DID document, so the JWT verifies under that key, not the first assertionMethod key, and meets the requirement',
      {
        card: card(AGENT, [[KYB, compactJwt({ ...noKid, kid: '#key-2' }, credential(), WEB_ISSUER_SECOND_KEY)]]),
        didDocuments: twoKeys,
        requireAttestations: [{ ...kybOfEntity(), issuers: [SERVED_WEB_ISSUER] }],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    ...documentFaultVectors(served, credential, noKid),
    ...didKeyIssuerVectors(),
    ruleVector('attestation-key-authentication-only',
      'A KYB credential from did:web:attestations.example whose proof names a key its DID document lists under authentication, not assertionMethod, signed under that key',
      'Rule 5: the proof verifies under a key its issuer lists under assertionMethod, so one under a key listed for authentication alone is key_not_authorized, though its signature verifies under that key',
      [KYB, signed(credential(), WEB_ISSUER_AUTHENTICATION_KEY, `${SERVED_WEB_ISSUER}#key-auth`)], 'key_not_authorized',
      { ...served, didDocuments: servedIssuerDocument([['key-1', ed25519Jwk(WEB_ISSUER_KEY)], ['key-auth', ed25519Jwk(WEB_ISSUER_AUTHENTICATION_KEY)]], ['key-1'], ['key-auth']) }),
    ruleVector('attestation-key-p256',
      'A KYB credential from did:web:attestations.example whose proof names the key its DID document lists under assertionMethod, a P-256 JWK',
      'Rule 5: a listed key that is not a usable Ed25519 key is did_invalid, whatever the proof',
      [KYB, signed(credential(), WEB_ISSUER_KEY, `${SERVED_WEB_ISSUER}#key-1`)], 'did_invalid',
      { ...served, didDocuments: servedIssuerDocument([['key-1', P256_JWK]], ['key-1']) }),
    ruleVector('attestation-key-small-order',
      'A KYB credential from did:web:attestations.example whose DID document lists under assertionMethod the Ed25519 identity point, a key of small order, its proof the signature R = identity, S = 0 under that key',
      'Rule 5: a key of small order is not a usable Ed25519 key, since under it that signature meets the verification equation for every message, so this one is did_invalid, never verified',
      [KYB, signedUnderSmallOrderKey(credential(), `${SERVED_WEB_ISSUER}#key-1`)], 'did_invalid',
      { ...served, didDocuments: servedIssuerDocument([['key-1', SMALL_ORDER_JWK]], ['key-1']) }),
    ruleVector('attestation-key-small-order-non-canonical',
      'The same credential, the DID document listing the identity point in its non-canonical encoding, y = p + 1',
      'Rule 5(l): a key is of small order in any encoding, canonical or not, so this one is not a usable Ed25519 key either, and is did_invalid',
      [KYB, signedUnderSmallOrderKey(credential(), `${SERVED_WEB_ISSUER}#key-1`)], 'did_invalid',
      { ...served, didDocuments: servedIssuerDocument([['key-1', SMALL_ORDER_NON_CANONICAL_JWK]], ['key-1']) }),
    ruleVector('attestation-key-no-point',
      'A KYB credential from did:web:attestations.example whose DID document lists under assertionMethod 32 bytes that encode no point of the curve, y = 2, its proof the signature R = identity, S = 0',
      'Rule 5: 32 bytes that encode no point are no key of small order, so they pass rule 5(l), and no signature verifies under them, so this one is invalid_proof',
      [KYB, signedUnderSmallOrderKey(credential(), `${SERVED_WEB_ISSUER}#key-1`)], 'invalid_proof',
      { ...served, didDocuments: servedIssuerDocument([['key-1', NO_POINT_JWK]], ['key-1']) }),
    ruleVector('attestation-jwt-key-p256',
      'A KYB credential as a JWT from did:web:attestations.example whose kid names the key its DID document lists under assertionMethod, a P-256 JWK',
      'Rule 5(l): a credential as a JWT is held to a usable Ed25519 key as one as an object is, so a P-256 key is did_invalid, whatever the signature',
      [KYB, compactJwt({ ...noKid, kid: `${SERVED_WEB_ISSUER}#key-1` }, credential(), WEB_ISSUER_KEY)], 'did_invalid',
      { ...served, didDocuments: servedIssuerDocument([['key-1', P256_JWK]], ['key-1']) }),
    ruleVector('attestation-jwt-key-small-order',
      'A KYB credential as a JWT from did:web:attestations.example whose kid names the key its DID document lists under assertionMethod, the Ed25519 identity point, its signature R = identity, S = 0, which no private key made',
      'Rule 5(l): a key of small order is not a usable Ed25519 key for a JWT either, since under it that signature meets the verification equation for every message, so a verifier that skipped the check would take a forgery as the issuer\'s; this one is did_invalid, never verified',
      [KYB, jwtUnderSmallOrderKey({ ...noKid, kid: `${SERVED_WEB_ISSUER}#key-1` }, credential())], 'did_invalid',
      { ...served, didDocuments: servedIssuerDocument([['key-1', SMALL_ORDER_JWK]], ['key-1']) }),
    ruleVector('attestation-jwt-key-small-order-non-canonical',
      'The same JWT, the DID document listing the identity point in its non-canonical encoding, y = p + 1',
      'Rule 5(l): a key is of small order in any encoding, canonical or not, so this one is did_invalid for a JWT as for a credential as an object',
      [KYB, jwtUnderSmallOrderKey({ ...noKid, kid: `${SERVED_WEB_ISSUER}#key-1` }, credential())], 'did_invalid',
      { ...served, didDocuments: servedIssuerDocument([['key-1', SMALL_ORDER_NON_CANONICAL_JWK]], ['key-1']) }),
    ruleVector('attestation-jwt-key-no-point',
      'The same JWT, the DID document listing 32 bytes that encode no point of the curve, y = 2',
      'Rule 5: 32 bytes that encode no point pass rule 5(l), and no signature verifies under them, so this JWT is invalid_proof',
      [KYB, jwtUnderSmallOrderKey({ ...noKid, kid: `${SERVED_WEB_ISSUER}#key-1` }, credential())], 'invalid_proof',
      { ...served, didDocuments: servedIssuerDocument([['key-1', NO_POINT_JWK]], ['key-1']) }),
    vector('attestation-key-multikey',
      'A KYB credential from did:web:attestations.example whose proof names the key its DID document lists under assertionMethod as a Multikey, its publicKeyMultibase z and then the header 0xed 0x01 and the key in base58btc',
      'Rule 5(l): a publicKeyMultibase is a Multikey, so the key is the 32 bytes after its header, and the credential verifies under it and meets the requirement',
      {
        card: card(AGENT, [[KYB, signed(credential(), WEB_ISSUER_KEY, `${SERVED_WEB_ISSUER}#key-1`)]]),
        didDocuments: servedIssuerKeyMembers({ publicKeyMultibase: multikey(keyBytes(WEB_ISSUER_KEY)) }),
        requireAttestations: [{ ...kybOfEntity(), issuers: [SERVED_WEB_ISSUER] }],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    ruleVector('attestation-key-multibase-no-header',
      'The same credential, its DID document stating the key as a publicKeyMultibase that is z and the 32 bytes of the key alone in base58btc, with no Multikey header',
      'Rule 5(l): a publicKeyMultibase is a Multikey, whose header is 0xed 0x01, so 32 bytes without it state no Ed25519 key and the key is did_invalid, though the bytes are the key that signed the credential',
      [KYB, signed(credential(), WEB_ISSUER_KEY, `${SERVED_WEB_ISSUER}#key-1`)], 'did_invalid',
      { ...served, didDocuments: servedIssuerKeyMembers({ publicKeyMultibase: `z${base58Encode(keyBytes(WEB_ISSUER_KEY))}` }) }),
    vector('attestation-key-base58',
      'The same credential, its DID document stating the key as an Ed25519VerificationKey2018 whose publicKeyBase58 is the 32 bytes of the key in base58btc',
      'Rule 5(l): a publicKeyBase58 is the key alone in base58btc, so the credential verifies under it and meets the requirement',
      {
        card: card(AGENT, [[KYB, signed(credential(), WEB_ISSUER_KEY, `${SERVED_WEB_ISSUER}#key-1`)]]),
        didDocuments: servedIssuerKeyMembers({ publicKeyBase58: base58Encode(keyBytes(WEB_ISSUER_KEY)) }, 'Ed25519VerificationKey2018'),
        requireAttestations: [{ ...kybOfEntity(), issuers: [SERVED_WEB_ISSUER] }],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    ruleVector('attestation-key-jwk-null-first',
      'The same credential, its DID document\'s method stating publicKeyJwk as null and then the key as a Multikey publicKeyMultibase',
      'Rule 5(l) and **Checks**: the key is the one the first of publicKeyJwk, publicKeyMultibase and publicKeyBase58 in that order the method states gives, and a member stated as null is stated, so the key is read from a publicKeyJwk that states none and is did_invalid, though the publicKeyMultibase after it is the key that signed the credential',
      [KYB, signed(credential(), WEB_ISSUER_KEY, `${SERVED_WEB_ISSUER}#key-1`)], 'did_invalid',
      { ...served, didDocuments: servedIssuerKeyMembers({ publicKeyJwk: null, publicKeyMultibase: multikey(keyBytes(WEB_ISSUER_KEY)) }) }),
    ruleVector('attestation-key-first-member-read',
      'The same credential, its DID document\'s method stating another party\'s key as its publicKeyMultibase and the key that signed the credential as its publicKeyBase58',
      'Rule 5(l): a method that states more than one key member gives the key the first of publicKeyJwk, publicKeyMultibase and publicKeyBase58 in that order gives, whatever the others state, so the credential is checked under the publicKeyMultibase key alone and is invalid_proof',
      [KYB, signed(credential(), WEB_ISSUER_KEY, `${SERVED_WEB_ISSUER}#key-1`)], 'invalid_proof',
      { ...served, didDocuments: servedIssuerKeyMembers({ publicKeyMultibase: multikey(keyBytes(FORGER)), publicKeyBase58: base58Encode(keyBytes(WEB_ISSUER_KEY)) }) }),
    ruleVector('attestation-jwt-key-multibase-no-header',
      'A KYB credential as a JWT from did:web:attestations.example whose kid names the key its DID document lists under assertionMethod, a publicKeyMultibase with no Multikey header',
      'Rule 5(l): a credential as a JWT reads its key as one as an object does, so 32 bytes with no Multikey header state no Ed25519 key, and the key is did_invalid',
      [KYB, compactJwt({ ...noKid, kid: `${SERVED_WEB_ISSUER}#key-1` }, credential(), WEB_ISSUER_KEY)], 'did_invalid',
      { ...served, didDocuments: servedIssuerKeyMembers({ publicKeyMultibase: `z${base58Encode(keyBytes(WEB_ISSUER_KEY))}` }) }),
    vector('attestation-jwt-key-base58',
      'The same JWT, the DID document stating the key as an Ed25519VerificationKey2018 publicKeyBase58',
      'Rule 5(l): a credential as a JWT reads a publicKeyBase58 as one as an object does, so it verifies and meets the requirement',
      {
        card: card(AGENT, [[KYB, compactJwt({ ...noKid, kid: `${SERVED_WEB_ISSUER}#key-1` }, credential(), WEB_ISSUER_KEY)]]),
        didDocuments: servedIssuerKeyMembers({ publicKeyBase58: base58Encode(keyBytes(WEB_ISSUER_KEY)) }, 'Ed25519VerificationKey2018'),
        requireAttestations: [{ ...kybOfEntity(), issuers: [SERVED_WEB_ISSUER] }],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    ruleVector('attestation-jwt-duplicate-kid-last-read',
      'A KYB credential as a JWT from did:web:attestations.example whose header names kid twice, the issuer\'s key first and a key of did:web:evil.example last',
      'Rule 1(c): a JWT\'s header is read as SPEC.md §7.8 reads one, keeping of the members that share a name the lexically last, so its kid names a key of another DID and it is key_not_authorized, before its issuer is resolved, though the first kid names the key that signed it',
      [KYB, compactJwtOfTexts(`{"alg":"EdDSA","typ":"vc+jwt","kid":"${SERVED_WEB_ISSUER}#key-1","kid":"did:web:evil.example#key-1"}`, JSON.stringify(credential()), WEB_ISSUER_KEY)],
      'key_not_authorized', { ...served, didDocuments: servedIssuerDocument([['key-1', ed25519Jwk(WEB_ISSUER_KEY)]], ['key-1']), beforeResolution: true }),
    vector('attestation-jwt-duplicate-kid-escaped',
      'The same JWT, its header naming a key of did:web:evil.example as its kid first and the issuer\'s key last under the name written "k\\u0069d"',
      'Rule 1(c): members share a name once their escapes are decoded, so the last, the issuer\'s key, is the kid, and the JWT verifies and meets the requirement',
      {
        card: card(AGENT, [[KYB, compactJwtOfTexts(`{"alg":"EdDSA","typ":"vc+jwt","kid":"did:web:evil.example#key-1","k\\u0069d":"${SERVED_WEB_ISSUER}#key-1"}`, JSON.stringify(credential()), WEB_ISSUER_KEY)]]),
        didDocuments: servedIssuerDocument([['key-1', ed25519Jwk(WEB_ISSUER_KEY)]], ['key-1']),
        requireAttestations: [{ ...kybOfEntity(), issuers: [SERVED_WEB_ISSUER] }],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    ruleVector('attestation-jwt-duplicate-issuer-last-read',
      'A KYB credential as a JWT from did:web:attestations.example, signed under its key, whose payload names issuer twice, did:web:attestations.example first and did:web:evil.example last',
      'Rule 1(c): the payload\'s issuer is the lexically last, did:web:evil.example, an issuer the requirement does not name, so the credential is untrusted_issuer, before its issuer is resolved, and is no credential the requirement could take, which is attestation_required, though the first issuer is the one the requirement trusts and its key signed it. Its kid is also a key of did:web:attestations.example, not of the issuer it is read to name, which rule 5(h) refuses as key_not_authorized',
      [KYB, compactJwtOfTexts(JSON.stringify({ ...noKid, kid: `${SERVED_WEB_ISSUER}#key-1` }), JSON.stringify(credential()).replace(/\}$/, ',"issuer":"did:web:evil.example"}'), WEB_ISSUER_KEY)],
      'untrusted_issuer', { ...served, requirementCode: 'attestation_required', didDocuments: servedIssuerDocument([['key-1', ed25519Jwk(WEB_ISSUER_KEY)]], ['key-1']), beforeResolution: true, alsoBreaks: ['key_not_authorized'] }),
    ...otherSpellingsOfX(WEB_ISSUER_KEY).flatMap(([name, spelling, x]) => {
      const didDocuments = servedIssuerDocument([['key-1', { ...ed25519Jwk(WEB_ISSUER_KEY), x }]], ['key-1']);
      return [
        ruleVector(`attestation-key-x-${name}`,
          `A KYB credential from did:web:attestations.example whose proof names the key its DID document lists under assertionMethod as a publicKeyJwk whose x is the key's bytes with ${spelling}`,
          'Rule 5(l): a JWK\'s x is the key\'s 32 bytes in base64url as RFC 7515 §2 writes it, 43 characters with no set bits past the last byte, so any other spelling gives no key and the credential is did_invalid, though the bytes it spells are the key that signed it',
          [KYB, signed(credential(), WEB_ISSUER_KEY, `${SERVED_WEB_ISSUER}#key-1`)], 'did_invalid', { ...served, didDocuments }),
        ruleVector(`attestation-jwt-key-x-${name}`,
          `The same credential as a JWT whose kid names that key, its x the key's bytes with ${spelling}`,
          'Rule 5(l): a credential as a JWT reads its key as one as an object does, so an x spelled otherwise than RFC 7515 §2 writes it gives no key and the JWT is did_invalid',
          [KYB, compactJwt({ ...noKid, kid: `${SERVED_WEB_ISSUER}#key-1` }, credential(), WEB_ISSUER_KEY)], 'did_invalid', { ...served, didDocuments }),
      ];
    }),
    ...(['object', 'jwt'] as const).map((form) => {
      const didDocuments = servedIssuerDocument([['key-1', { ...ed25519Jwk(WEB_ISSUER_KEY), key_ops: ['sign'] }]], ['key-1']);
      const attestation: Attestation = form === 'object'
        ? [KYB, signed(credential(), WEB_ISSUER_KEY, `${SERVED_WEB_ISSUER}#key-1`)]
        : [KYB, compactJwt({ ...noKid, kid: `${SERVED_WEB_ISSUER}#key-1` }, credential(), WEB_ISSUER_KEY)];
      return vector(form === 'object' ? 'attestation-key-jwk-key-ops' : 'attestation-jwt-key-jwk-key-ops',
        `A KYB credential ${form === 'object' ? 'as an object' : 'as a JWT'} from did:web:attestations.example signed under the key its DID document lists under assertionMethod, a publicKeyJwk that also states key_ops ["sign"]`,
        'Rule 5(l): a JWK gives its key as its x, and no other member of it is read, so its key_ops does not keep the key from verifying, in either form, and the credential meets the requirement',
        {
          card: card(AGENT, [attestation]),
          didDocuments,
          requireAttestations: [{ ...kybOfEntity(), issuers: [SERVED_WEB_ISSUER] }],
          expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
        });
    }),
    ...listSignerVectors(served.requirements),
    ruleVector('attestation-issuer-not-listed',
      'A KYB credential from did:web:kyb.example, an issuer the requirement names, the vector serving the DID document of did:web:attestations.example and no other',
      'Rule 5: the issuer\'s DID document could not be read, so the credential is did_unavailable, which is transient: the verifier could not decide',
      [KYB, unservedIssuerObject()], 'did_unavailable',
      { requirements: [unservedRequirement()], didDocuments: twoKeys }),
  ];
}

/**
 * Rule 5's checks of a credential as an object that need no DID document, each made before the
 * issuer is resolved: a KYB credential from {@link UNSERVED_WEB_ISSUER}, which cannot be resolved,
 * whose proof fails one of them, so a verifier that resolved first would report the resolution's code.
 */
function objectBeforeResolutionVectors(): ConformanceVector[] {
  const unserved = { requirements: [unservedRequirement()], beforeResolution: true };
  return [
    ruleVector('attestation-proof-cryptosuite-before-resolution',
      'A KYB credential as an object from did:web:kyb.example, an issuer the requirement names whose DID document the vector does not serve, whose DataIntegrityProof states the cryptosuite ecdsa-rdfc-2019',
      'Rule 5: that the proof is one DataIntegrityProof of the eddsa-jcs-2022 cryptosuite is checked before the issuer is resolved, so this one is invalid_proof, never the code of the resolution that would fail',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, cryptosuite: 'ecdsa-rdfc-2019' }))], 'invalid_proof', unserved),
    ruleVector('attestation-proof-purpose-before-resolution',
      'The same credential from did:web:kyb.example, its proof made for authentication',
      'Rule 5: that the proof is made for assertionMethod is checked before the issuer is resolved, so this one is key_not_authorized, never the code of the resolution that would fail',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, proofPurpose: 'authentication' }))], 'key_not_authorized', unserved),
    ruleVector('attestation-proof-key-of-other-did-before-resolution',
      'The same credential from did:web:kyb.example, its proof\'s verificationMethod a key of another DID',
      'Rule 5: that the proof\'s verificationMethod is a DID URL of its issuer is checked before the issuer is resolved, so this one is key_not_authorized, never the code of the resolution that would fail',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, verificationMethod: FORGER.kid }))], 'key_not_authorized', unserved),
    ruleVector('attestation-proof-value-before-resolution',
      'The same credential from did:web:kyb.example, its proofValue the Ed25519 signature written as base64url multibase ("u"), not base58btc ("z")',
      'Rule 5: that the proofValue is a base58btc multibase Ed25519 signature is checked before the issuer is resolved, so this one is invalid_proof, never the code of the resolution that would fail, though its bytes are the signature',
      [KYB, proofValueAsBase64url(unservedIssuerObject())], 'invalid_proof', unserved),
    ruleVector('attestation-proof-previous-proof-before-resolution',
      'The same credential from did:web:kyb.example, its proof stating a previousProof, so a member of a proof chain',
      'Rule 5: a proof that states previousProof is not one proof, and VC Data Integrity raises an error for its chain when the proof it names is not there; that the proof states none is checked before the issuer is resolved, so this one is invalid_proof, never the code of the resolution that would fail',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, previousProof: 'urn:uuid:0b0f7d36-5f1e-4c8a-9d2b-6a1e3c4f5a70' }))], 'invalid_proof', unserved),
    ruleVector('attestation-proof-purpose-and-value-before-resolution',
      'The same credential from did:web:kyb.example, its proof made for authentication and its proofValue written as base64url multibase ("u")',
      'Rule 5: the checks that need no DID document are made in their order, (b) before (d), so this proof, which breaks both, is key_not_authorized, the code of (b), never invalid_proof, the code of (d), nor the code of the resolution that would fail',
      [KYB, proofValueAsBase64url(unservedIssuerObject((proof) => ({ ...proof, proofPurpose: 'authentication' })))], 'key_not_authorized',
      { ...unserved, referenceOnly: RULE5_ORDER }),
    ruleVector('attestation-proof-previous-and-purpose-before-resolution',
      'The same credential from did:web:kyb.example, its proof stating a previousProof and made for authentication',
      'Rule 5: (a) comes before (b), so this proof, which breaks both, is invalid_proof, the code of (a), never key_not_authorized, the code of (b)',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, previousProof: 'urn:uuid:0b0f7d36-5f1e-4c8a-9d2b-6a1e3c4f5a70', proofPurpose: 'authentication' }))], 'invalid_proof',
      { ...unserved, referenceOnly: RULE5_ORDER }),
    ruleVector('attestation-proof-key-query-before-resolution',
      'The same credential from did:web:kyb.example, its proof\'s verificationMethod the issuer\'s DID, then "?versionId=1", then "#key-1"',
      'Rule 5: a proof\'s verificationMethod is the credential\'s issuer as the same string, then "#" and a fragment, so a DID URL with no query; this one is key_not_authorized, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, verificationMethod: `${UNSERVED_WEB_ISSUER}?versionId=1#key-1` }))], 'key_not_authorized', unserved),
    ruleVector('attestation-proof-key-no-fragment-before-resolution',
      'The same credential from did:web:kyb.example, its proof\'s verificationMethod the issuer\'s DID alone, with no fragment',
      'Rule 5: a proof\'s verificationMethod names a key, the issuer\'s DID then "#" and a fragment of at least one character, and the DID alone names none; this one is key_not_authorized, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, verificationMethod: UNSERVED_WEB_ISSUER }))], 'key_not_authorized', unserved),
    ruleVector('attestation-proof-key-empty-fragment-before-resolution',
      'The same credential from did:web:kyb.example, its proof\'s verificationMethod the issuer\'s DID and "#", with no fragment after it',
      'Rule 5(c): a proof\'s verificationMethod is the issuer\'s DID, then "#" and a fragment of at least one character, and an empty fragment names no key; this one is key_not_authorized, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, verificationMethod: `${UNSERVED_WEB_ISSUER}#` }))], 'key_not_authorized', unserved),
    ruleVector('attestation-proof-key-fragment-space-before-resolution',
      'The same credential from did:web:kyb.example, its proof\'s verificationMethod the issuer\'s DID, then "#key 1", a fragment with a space in it',
      'Rule 5(c): the fragment is written as RFC 3986 §3.5 writes one, which holds no space, so this verificationMethod names no key and is key_not_authorized, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, verificationMethod: `${UNSERVED_WEB_ISSUER}#key 1` }))], 'key_not_authorized', unserved),
    ruleVector('attestation-proof-key-fragment-second-hash-before-resolution',
      'The same credential from did:web:kyb.example, its proof\'s verificationMethod the issuer\'s DID, then "#key-1#2", a fragment with a second "#" in it',
      'Rule 5(c): the fragment is written as RFC 3986 §3.5 writes one, which holds no "#", so this verificationMethod names no key and is key_not_authorized, checked before the issuer is resolved, though its DID is the issuer\'s',
      [KYB, unservedIssuerObject((proof) => ({ ...proof, verificationMethod: `${UNSERVED_WEB_ISSUER}#key-1#2` }))], 'key_not_authorized', unserved),
  ];
}

/**
 * Rule 5's checks of a credential as a JWT that need no DID document, each made before the issuer
 * is resolved: a KYB credential from {@link UNSERVED_WEB_ISSUER}, which cannot be resolved, signed
 * with the alg EdDSA, whose header or signature length fails one of them, so a verifier that
 * resolved first would report the resolution's code.
 */
function jwtBeforeResolutionVectors(): ConformanceVector[] {
  const unserved = { requirements: [unservedRequirement()], beforeResolution: true };
  const header = { alg: 'EdDSA', typ: 'vc+jwt' };
  const wellFormed = unservedIssuerJwt({ ...header, kid: UNSERVED_WEB_ISSUER_KEY });
  return [
    ruleVector('attestation-jwt-kid-bare-fragment-before-resolution',
      'A VC Data Model 2.0 KYB credential as a JWT from did:web:kyb.example, an issuer the requirement names whose DID document the vector does not serve, its header\'s kid "key-1", a fragment with no "#"',
      'Rule 5: a JWT\'s kid is the issuer\'s DID, then "#" and a fragment, or "#" and a fragment alone, and "key-1" is neither; this one is key_not_authorized, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedIssuerJwt({ ...header, kid: 'key-1' })], 'key_not_authorized', unserved),
    ruleVector('attestation-jwt-kid-query-before-resolution',
      'The same JWT from did:web:kyb.example, its header\'s kid the issuer\'s DID, then "?versionId=1", then "#key-1"',
      'Rule 5: a JWT\'s kid is written as a proof\'s verificationMethod is, the issuer\'s DID as the same string, then "#" and a fragment, so a DID URL with no query; this one is key_not_authorized, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedIssuerJwt({ ...header, kid: `${UNSERVED_WEB_ISSUER}?versionId=1#key-1` })], 'key_not_authorized', unserved),
    ruleVector('attestation-jwt-kid-hash-alone-before-resolution',
      'The same JWT from did:web:kyb.example, its header\'s kid "#", a "#" with no fragment after it',
      'Rule 5: a JWT\'s kid may be "#" and a fragment of at least one character alone, and "#" alone names no key; this one is key_not_authorized, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedIssuerJwt({ ...header, kid: '#' })], 'key_not_authorized', unserved),
    ruleVector('attestation-jwt-kid-empty-fragment-before-resolution',
      'The same JWT from did:web:kyb.example, its header\'s kid the issuer\'s DID and "#", with no fragment after it',
      'Rule 5(h): a JWT\'s kid is written as a proof\'s verificationMethod is, the issuer\'s DID, then "#" and a fragment of at least one character, so an empty fragment names no key; this one is key_not_authorized, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedIssuerJwt({ ...header, kid: `${UNSERVED_WEB_ISSUER}#` })], 'key_not_authorized', unserved),
    ruleVector('attestation-jwt-kid-fragment-space-before-resolution',
      'The same JWT from did:web:kyb.example, its header\'s kid "#key 1", a fragment alone with a space in it',
      'Rule 5(h): a kid that is "#" and a fragment alone holds a fragment as RFC 3986 §3.5 writes one, which holds no space, so this kid names no key and is key_not_authorized, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedIssuerJwt({ ...header, kid: '#key 1' })], 'key_not_authorized', unserved),
    ruleVector('attestation-jwt-kid-fragment-second-hash-before-resolution',
      'The same JWT from did:web:kyb.example, its header\'s kid the issuer\'s DID, then "#key-1#2", a fragment with a second "#" in it',
      'Rule 5(h): a JWT\'s kid holds its fragment as RFC 3986 §3.5 writes one, which holds no "#", so this kid names no key and is key_not_authorized, checked before the issuer is resolved, though its DID is the issuer\'s',
      [KYB, unservedIssuerJwt({ ...header, kid: `${UNSERVED_WEB_ISSUER}#key-1#2` })], 'key_not_authorized', unserved),
    ruleVector('attestation-jwt-kid-host-case-before-resolution',
      'The same JWT from did:web:kyb.example, its header\'s kid did:web:KYB.example#key-1, the issuer\'s DID with its host in upper case',
      'Rule 5: a JWT\'s kid is written as a proof\'s verificationMethod is, the credential\'s issuer as the same string, then "#" and a fragment, and the same DID with its host in another case is not that string; this one is key_not_authorized, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedIssuerJwt({ ...header, kid: `${MISSPELT_WEB_ISSUER}#key-1` })], 'key_not_authorized', unserved),
    ruleVector('attestation-jwt-crit-b64-before-resolution',
      'The same JWT from did:web:kyb.example, its header\'s kid the issuer\'s key, stating crit ["b64"] and b64 false',
      'Rule 5: a credential\'s JWT header states neither crit nor b64, since RFC 7797 §7 forbids a JWT b64 and this version defines no extension crit could name; that it states neither is checked before the issuer is resolved, so this one is invalid_proof, never the code of the resolution that would fail',
      [KYB, unservedIssuerJwt({ ...header, kid: UNSERVED_WEB_ISSUER_KEY, crit: ['b64'], b64: false })], 'invalid_proof', unserved),
    ruleVector('attestation-jwt-b64-before-resolution',
      'The same JWT from did:web:kyb.example, its header stating b64 false and no crit',
      'Rule 5: a credential\'s JWT header states no b64, with crit or without it, so this one is invalid_proof, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, unservedIssuerJwt({ ...header, kid: UNSERVED_WEB_ISSUER_KEY, b64: false })], 'invalid_proof', unserved),
    ruleVector('attestation-jwt-signature-short-before-resolution',
      'The same JWT from did:web:kyb.example, its header\'s kid the issuer\'s key, its signature part the first 32 bytes of its Ed25519 signature',
      'Rule 5: a JWT\'s signature is 64 bytes, the length of the Ed25519 signature its alg names, and that is checked before the issuer is resolved, so this one is invalid_proof, never the code of the resolution that would fail',
      [KYB, withSignature(wellFormed, (signature) => Buffer.from(signature, 'base64url').subarray(0, 32).toString('base64url'))], 'invalid_proof', unserved),
    ruleVector('attestation-jwt-signature-empty-before-resolution',
      'The same JWT from did:web:kyb.example, its signature part empty',
      'Rule 5: an empty signature is 0 bytes, not the 64 of an Ed25519 signature, so this one is invalid_proof, checked before the issuer is resolved, never the code of the resolution that would fail',
      [KYB, withSignature(wellFormed, () => '')], 'invalid_proof', unserved),
  ];
}

/** Rule 6: the clock is inside the window, stated with the data model's own members. */
function windowVectors(): ConformanceVector[] {
  return (['2.0', '1.1'] as const).flatMap((model) => {
    const [start, end] = model === '2.0' ? ['validFrom', 'validUntil'] : ['issuanceDate', 'expirationDate'];
    const name = model === '2.0' ? 'v2' : 'v1';
    return [
      ruleVector(`attestation-expired-${name}`,
        `A VC Data Model ${model} KYB credential whose ${end} is before the verifier's clock`,
        `Rule 6: the clock is past the end ${end} states, beyond any clock tolerance, so it is attestation_expired`,
        [KYB, objectCredential(kyb({ model, end: ENDED }))], 'attestation_expired'),
      ruleVector(`attestation-not-yet-valid-${name}`,
        `A VC Data Model ${model} KYB credential whose ${start} is after the verifier's clock`,
        `Rule 6: the clock is before the start ${start} states, beyond any clock tolerance, so it is attestation_not_yet_valid`,
        [KYB, objectCredential(kyb({ model, start: STARTS_LATER }))], 'attestation_not_yet_valid'),
    ];
  }).concat(
    ruleVector('attestation-expired-past-tolerance',
      `A KYB credential whose validUntil is ${MAX_CLOCK_TOLERANCE_S + 1} seconds before the verifier's clock`,
      `Rule 6: a verifier may hold each bound with a clock tolerance of no more than ${MAX_CLOCK_TOLERANCE_S} seconds, so the clock is past this end under every tolerance it may hold: attestation_expired`,
      [KYB, objectCredential(kyb({ end: ENDED_PAST_TOLERANCE }))], 'attestation_expired'),
    ruleVector('attestation-not-yet-valid-past-tolerance',
      `A KYB credential whose validFrom is ${MAX_CLOCK_TOLERANCE_S + 1} seconds after the verifier's clock`,
      `Rule 6: a verifier may hold each bound with a clock tolerance of no more than ${MAX_CLOCK_TOLERANCE_S} seconds, so the clock is before this start under every tolerance it may hold: attestation_not_yet_valid`,
      [KYB, objectCredential(kyb({ start: STARTS_PAST_TOLERANCE }))], 'attestation_not_yet_valid'),
    ruleVector('attestation-expired-past-tolerance-fraction',
      `A KYB credential whose validUntil, ${ENDED_PAST_TOLERANCE_FRACTION}, is ${MAX_CLOCK_TOLERANCE_S} seconds and half a millisecond before the verifier's clock`,
      `Rule 6: an end finer than the instants a verifier holds is read as the last of them at or before it, so a verifier that holds the most tolerance, ${MAX_CLOCK_TOLERANCE_S} seconds, and the millisecond reads this end a millisecond more than the tolerance before its clock, never at the tolerance: attestation_expired`,
      [KYB, objectCredential(kyb({ end: ENDED_PAST_TOLERANCE_FRACTION }))], 'attestation_expired'),
    ruleVector('attestation-not-yet-valid-past-tolerance-fraction',
      `A KYB credential whose validFrom, ${STARTS_PAST_TOLERANCE_FRACTION}, is ${MAX_CLOCK_TOLERANCE_S} seconds and half a millisecond after the verifier's clock`,
      `Rule 6: a start finer than the instants a verifier holds is read as the first of them at or after it, so a verifier that holds the most tolerance, ${MAX_CLOCK_TOLERANCE_S} seconds, and the millisecond reads this start a millisecond more than the tolerance after its clock, never at the tolerance, as one that cut the fraction would: attestation_not_yet_valid`,
      [KYB, objectCredential(kyb({ start: STARTS_PAST_TOLERANCE_FRACTION }))], 'attestation_not_yet_valid'),
    ruleVector('attestation-window-ends-before-start',
      `A KYB credential whose validFrom, ${STARTS_LATER}, is after the verifier's clock and whose validUntil, ${ENDED}, is before it, so its window ends before it starts`,
      'Rule 6: a clock both past the end and before the start gives attestation_expired, never attestation_not_yet_valid',
      [KYB, objectCredential(kyb({ start: STARTS_LATER, end: ENDED }))], 'attestation_expired'),
    ruleVector('attestation-jwt-exp-passed',
      'A VC Data Model 1.1 KYB credential as a VC-JWT whose exp is before the verifier\'s clock, its vc claim stating no expirationDate',
      'Rule 6: the window ends at the earliest end stated, a JWT\'s exp among them, so the credential is attestation_expired though its vc claim states no end',
      [KYB, jwtCredential(kyb({ model: '1.1', end: ENDED }))], 'attestation_expired'),
    ruleVector('attestation-proof-expired',
      'A KYB credential whose validUntil is after the verifier\'s clock, signed with a proof whose expires is before it',
      'Rule 6: the window ends at the earliest end stated, its proof\'s expires among them, so the credential is attestation_expired once its proof verifies',
      [KYB, signed(objectDocument(kyb()), KYB_ISSUER, KYB_ISSUER.kid, (proof) => ({ ...proof, expires: ENDED }))], 'attestation_expired'),
  );
}

/** Rule 7: each revocation and suspension entry is read from its keeper's list, and no other purpose is. */
function statusVectors(): ConformanceVector[] {
  const withStatus = (status: unknown): Attestation => [KYB, objectCredential(kyb({ status }))];
  const clearVector = (id: string, description: string, reason: string, status: unknown): ConformanceVector =>
    vector(id, description, reason, {
      card: card(AGENT, [withStatus(status)]),
      requireAttestations: [kybOfEntity()],
      statusLists: STATUS_LISTS,
      expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
    });
  return [
    ruleVector('attestation-revoked',
      'A KYB credential with a revocation entry whose bit is set in its issuer\'s list',
      'Rule 7: the revocation bit is set, so it is attestation_revoked',
      withStatus(statusEntry('revocation', REVOCATION_LIST_URL, REVOKED_INDEX)), 'attestation_revoked', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-suspended',
      'A KYB credential with a suspension entry whose bit is set in its issuer\'s list',
      'Rule 7: the suspension bit is set, so it is attestation_suspended, not attestation_revoked',
      withStatus(statusEntry('suspension', SUSPENSION_LIST_URL, SUSPENDED_INDEX)), 'attestation_suspended', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-revoked-then-suspended',
      'A KYB credential with a revocation entry and then a suspension entry, each bit set in its issuer\'s list',
      'Rule 7: the entries are read in the order the credential states them, and the first whose bit is set is the verdict, so it is attestation_revoked',
      withStatus([statusEntry('revocation', REVOCATION_LIST_URL, REVOKED_INDEX), statusEntry('suspension', SUSPENSION_LIST_URL, SUSPENDED_INDEX)]),
      'attestation_revoked', { statusLists: STATUS_LISTS, referenceOnly: RULE7_ORDER }),
    ruleVector('attestation-suspended-then-revoked',
      'The same two entries in the other order, the suspension entry first',
      'Rule 7: the entries are read in the order the credential states them, and the first whose bit is set is the verdict, so it is attestation_suspended',
      withStatus([statusEntry('suspension', SUSPENSION_LIST_URL, SUSPENDED_INDEX), statusEntry('revocation', REVOCATION_LIST_URL, REVOKED_INDEX)]),
      'attestation_suspended', { statusLists: STATUS_LISTS, referenceOnly: RULE7_ORDER }),
    ruleVector('attestation-status-unreadable-then-revoked',
      'A KYB credential with two revocation entries: first one at a list the vector does not serve, then one whose bit is set in its issuer\'s revocation list',
      'Rule 7: the first set bit is the verdict, though an entry before it could not be read, since a list that answers for the credential has shown it revoked and asking again cannot change that: attestation_revoked, not the transient status_unavailable of the first entry',
      withStatus([statusEntry('revocation', UNSERVED_LIST_URL, REVOKED_INDEX), statusEntry('revocation', REVOCATION_LIST_URL, REVOKED_INDEX)]),
      'attestation_revoked', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-revoked-then-unreadable',
      'The same two entries in the other order, the entry whose bit is set first',
      'Rule 7: the first set bit is the verdict, and an entry after it that could not be read does not make the credential\'s status undecided: attestation_revoked',
      withStatus([statusEntry('revocation', REVOCATION_LIST_URL, REVOKED_INDEX), statusEntry('revocation', UNSERVED_LIST_URL, REVOKED_INDEX)]),
      'attestation_revoked', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-unreadable-then-clear',
      'A KYB credential with two revocation entries: first one at a list the vector does not serve, then one whose bit is clear in its issuer\'s revocation list',
      'Rule 7: with no entry\'s bit set, the credential holds only when every entry was read with its bit clear, so it is refused with the code of the first entry that could not be read, status_unavailable, which is transient',
      withStatus([statusEntry('revocation', UNSERVED_LIST_URL, REVOKED_INDEX), statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX)]),
      'status_unavailable', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-unreadable-codes-in-order',
      'A KYB credential with two revocation entries, neither readable: first one at a list its issuer secured as a compact JWT, then one at a list the vector does not serve',
      'Rule 7: with no entry\'s bit set, the credential is refused with the code of the first entry that could not be read, in the order it states them: status_signer_untrusted, which asking again will not change, not the transient status_unavailable of the second',
      withStatus([statusEntry('revocation', JWT_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusEntry('revocation', UNSERVED_LIST_URL, REVOKED_INDEX)]),
      'status_signer_untrusted', { statusLists: { ...STATUS_LISTS, [JWT_LIST_URL]: jwtStatusList(JWT_LIST_URL, 'revocation', []) }, referenceOnly: RULE7_ORDER }),
    ruleVector('attestation-status-unreadable-codes-in-order-reversed',
      'The same two entries in the other order: first the one at a list the vector does not serve, then the one at a list its issuer secured as a compact JWT',
      'Rule 7: the first entry that could not be read decides, whichever code it gives, so this one is the transient status_unavailable of the first entry, not the status_signer_untrusted of the second, which a verifier that preferred a code that asking again will not change would give',
      withStatus([statusEntry('revocation', UNSERVED_LIST_URL, REVOKED_INDEX), statusEntry('revocation', JWT_LIST_URL, EXAMPLE_REVOCATION_INDEX)]),
      'status_unavailable', { statusLists: { ...STATUS_LISTS, [JWT_LIST_URL]: jwtStatusList(JWT_LIST_URL, 'revocation', []) }, referenceOnly: RULE7_ORDER }),
    ruleVector('attestation-status-index-past-end',
      `A KYB credential with a revocation entry whose index, ${LIST_BYTES * 8}, is the first past the end of its issuer's list of ${LIST_BYTES * 8} entries`,
      'Rule 7(e): an index at or past the end of the list names no bit, and no later read of the list changes that, so it is attestation_malformed, not the transient status_unavailable',
      withStatus(statusEntry('revocation', REVOCATION_LIST_URL, LIST_BYTES * 8)), 'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-index-not-digits-unserved',
      'A KYB credential with a revocation entry whose statusListIndex is "x", at a list the vector does not serve',
      'Rule 7(c): an index that is not ASCII digits names no bit of any list, and the verifier reads the entry before its list, so it is attestation_malformed, never the transient status_unavailable of the list it could not read',
      withStatus({ ...statusEntry('revocation', UNSERVED_LIST_URL, REVOKED_INDEX), statusListIndex: 'x' }), 'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-index-too-large-unserved',
      'A KYB credential with a revocation entry whose statusListIndex is "9007199254740992", 2^53, at a list the vector does not serve',
      'Rule 7(c) and SPEC.md §6.6: an index is at most 2^53 - 1, the largest integer I-JSON holds exactly, so this one names no bit of any list, and the verifier reads the entry before its list: attestation_malformed, never the transient status_unavailable of the list it could not read',
      withStatus({ ...statusEntry('revocation', UNSERVED_LIST_URL, REVOKED_INDEX), statusListIndex: '9007199254740992' }), 'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-index-largest-unserved',
      'A KYB credential with a revocation entry whose statusListIndex is "9007199254740991", 2^53 - 1, at a list the vector does not serve',
      'Rule 7(c) and SPEC.md §6.6: 2^53 - 1 is the largest index an entry may state, so the entry is read, and its list cannot be: status_unavailable, which is transient, never attestation_malformed',
      withStatus({ ...statusEntry('revocation', UNSERVED_LIST_URL, REVOKED_INDEX), statusListIndex: '9007199254740991' }), 'status_unavailable', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-unreadable-then-index-too-large',
      'A KYB credential with two revocation entries: first one at a list the vector does not serve, then one whose statusListIndex is "9007199254740992", 2^53',
      'Rule 7: every entry is held to (b) and (c) before any list is read, and an index past 2^53 - 1 fails (c), so the second entry makes the credential attestation_malformed before the first entry\'s list is asked for, never the transient status_unavailable of that list',
      withStatus([statusEntry('revocation', UNSERVED_LIST_URL, REVOKED_INDEX), { ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusListIndex: '9007199254740992' }]),
      'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-index-too-large-then-revoked',
      'A KYB credential with two revocation entries: first one whose statusListIndex is "9007199254740992", 2^53, then one whose bit is set in its issuer\'s revocation list',
      'Rule 7(c): an entry no list could answer makes the credential attestation_malformed though a later entry\'s bit is set, since it is decided before any list is read, never attestation_revoked',
      withStatus([{ ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusListIndex: '9007199254740992' }, statusEntry('revocation', REVOCATION_LIST_URL, REVOKED_INDEX)]),
      'attestation_malformed', { statusLists: STATUS_LISTS, referenceOnly: RULE7_ORDER }),
    ruleVector('attestation-status-index-too-large-then-other-type',
      'A KYB credential with two revocation entries: first one whose statusListIndex is "9007199254740992", 2^53, then one whose type is StatusList2021Entry, which the verifier has no checker for',
      'Rule 7: the entries are taken in the credential\'s order, each held to (b) and then to (c), and the first check an entry fails gives the code, so the first entry\'s (c) decides: attestation_malformed, never the configuration_error of the second entry\'s (b)',
      withStatus([{ ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusListIndex: '9007199254740992' }, { ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), type: 'StatusList2021Entry' }]),
      'attestation_malformed', { statusLists: STATUS_LISTS, referenceOnly: RULE7_ORDER }),
    ruleVector('attestation-status-index-not-digits-no-checker',
      'A KYB credential with a revocation entry whose statusListIndex is "x", read by a verifier given no status lists, so with no checker for any entry',
      'Rule 7: each entry is held to (b), that there is a checker for it, before (c), that the checker can read it, so with no checker the entry is configuration_error, which says the verifier could not decide, and never attestation_malformed',
      withStatus({ ...statusEntry('revocation', UNSERVED_LIST_URL, REVOKED_INDEX), statusListIndex: 'x' }), 'configuration_error'),
    ruleVector('attestation-status-index-not-digits-then-clear',
      'The same entry, then a revocation entry whose bit is clear in its issuer\'s revocation list',
      'Rule 7: with no entry\'s bit set, the credential is refused with the code of the first entry that could not be read, here attestation_malformed, which asking again does not change, though the list it names cannot be read',
      withStatus([{ ...statusEntry('revocation', UNSERVED_LIST_URL, REVOKED_INDEX), statusListIndex: 'x' }, statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX)]),
      'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-size-two-revoked',
      `A KYB credential with a revocation entry whose statusSize is 2, at index ${REVOKED_INDEX}, whose bit is set in its issuer's revocation list`,
      'Rule 7(c): an entry whose statusSize is not 1 names no bit of a list of one-bit entries, so it is attestation_malformed, before any list is read, never the attestation_revoked of a verifier that read the bit at its index',
      withStatus({ ...statusEntry('revocation', REVOCATION_LIST_URL, REVOKED_INDEX), statusSize: 2 }), 'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-size-two-clear',
      `The same entry at index ${EXAMPLE_REVOCATION_INDEX}, whose bit is clear in that list`,
      'Rule 7(c): an entry whose statusSize is not 1 is attestation_malformed, before any list is read, though the bit at its index is clear, so a verifier that read that bit would let the credential verify',
      withStatus({ ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusSize: 2 }), 'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-unreadable-then-size-two',
      'A KYB credential with two revocation entries: first one at a list the vector does not serve, then one whose statusSize is 2',
      'Rule 7: every entry is held to (b) and (c) before any list is read, and a statusSize other than 1 fails (c), so the second entry makes the credential attestation_malformed before the first entry\'s list is asked for, never the transient status_unavailable of that list',
      withStatus([statusEntry('revocation', UNSERVED_LIST_URL, REVOKED_INDEX), { ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusSize: 2 }]),
      'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-url-relative',
      `A KYB credential with a revocation entry whose statusListCredential is "/credentials/status/3", a relative URL, at an index whose bit is clear in the list the vector serves at ${REVOCATION_LIST_URL}`,
      'Rule 7(c): an entry\'s statusListCredential is a string that is an absolute URL, so this entry names no list and is attestation_malformed, before any list is read, never a list that could not be read',
      withStatus({ ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusListCredential: '/credentials/status/3' }), 'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-url-leading-space',
      `A KYB credential with a revocation entry whose statusListCredential is " ${REVOCATION_LIST_URL}", the URL of a list the vector serves after a space, at an index whose bit is clear in that list`,
      'Rule 7(c) and SPEC.md §6.6: an absolute URL is a URI as RFC 3986 §3 defines one, with nothing before or after it, so this entry names no list and is attestation_malformed, before any list is read, though a URL parser that trims the space would read the served list',
      withStatus({ ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusListCredential: ` ${REVOCATION_LIST_URL}` }), 'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-url-not-ascii',
      'A KYB credential with a revocation entry whose statusListCredential is "https://kyb.example/credentials/st\u00e4tus/3", whose path holds a character outside ASCII',
      'Rule 7(c) and SPEC.md §6.6: a URI holds no character outside ASCII (RFC 3986 §2), so this entry names no list and is attestation_malformed, before any list is read, though a URL parser would percent-encode the character and fetch the result',
      withStatus({ ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusListCredential: `${STATUS_BASE.replace('status', 'st\u00e4tus')}/3` }), 'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-url-bad-percent',
      `A KYB credential with a revocation entry whose statusListCredential is "${STATUS_BASE}/%zz", a % that opens no two hexadecimal digits`,
      'Rule 7(c) and SPEC.md §6.6: a URI\'s % opens two hexadecimal digits (RFC 3986 §2.1), so this entry names no list and is attestation_malformed, before any list is read, though a URL parser would read the % as it is',
      withStatus({ ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusListCredential: `${STATUS_BASE}/%zz` }), 'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-url-port-past-range',
      'A KYB credential with a revocation entry whose statusListCredential is "https://kyb.example:99999/credentials/status/3", whose port is past 65535, a URL the vector serves no list at',
      'Rule 7(c) and SPEC.md §6.6: RFC 3986 §3.2.3 writes a port as any digits, so this URL is a URI and the entry is read; whether its host can be reached is no part of the URL, and the list it names cannot be read (status_unavailable), though a URL parser refuses the port',
      withStatus({ ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusListCredential: 'https://kyb.example:99999/credentials/status/3' }), 'status_unavailable', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-id-is-list-url',
      'A KYB credential with a revocation entry whose id is the URL of its list, at an index whose bit is clear in its issuer\'s revocation list',
      'Rule 7(c): an entry\'s id, when it states one, is not the URL of its list (SPEC.md §6.6), so this entry is attestation_malformed, though its list is served and its bit is clear',
      withStatus({ ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), id: REVOCATION_LIST_URL }), 'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-unreadable-then-malformed',
      'A KYB credential with a revocation entry at a list the vector does not serve, then a revocation entry whose statusListIndex is "x" at its issuer\'s revocation list',
      'Rule 7(b) and (c): whether the checker can read each entry is decided before any list is read, so the second entry makes the credential attestation_malformed, which asking again does not change, and the list of the first, which cannot be read, never gives its transient status_unavailable',
      withStatus([statusEntry('revocation', UNSERVED_LIST_URL, EXAMPLE_REVOCATION_INDEX), { ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusListIndex: 'x' }]),
      'attestation_malformed', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-malformed-then-revoked',
      'A KYB credential with a revocation entry whose statusListIndex is "x", then a revocation entry whose bit is set in its issuer\'s revocation list',
      'Rule 7(c): an entry no list could answer is decided before any list is read, though a later entry\'s bit is set, so the credential is attestation_malformed, as rule 7(b) decides an entry of another type before a set bit',
      withStatus([{ ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusListIndex: 'x' }, statusEntry('revocation', REVOCATION_LIST_URL, REVOKED_INDEX)]),
      'attestation_malformed', { statusLists: STATUS_LISTS, referenceOnly: RULE7_ORDER }),
    ruleVector('attestation-status-index-leading-zeros',
      `A KYB credential with a revocation entry whose statusListIndex is "000${REVOKED_INDEX}", the index ${REVOKED_INDEX} after three zeros, whose bit is set in its issuer's revocation list`,
      `Rule 7(c): an index is a string of ASCII digits that may open with zeros, naming the bit of its value, ${REVOKED_INDEX}, which is set, so it is attestation_revoked`,
      withStatus({ ...statusEntry('revocation', REVOCATION_LIST_URL, REVOKED_INDEX), statusListIndex: `000${REVOKED_INDEX}` }), 'attestation_revoked', { statusLists: STATUS_LISTS }),
    clearVector('attestation-status-example-1',
      'A KYB credential with the two status entries of Bitstring Status List v1.0 Example 1, a revocation entry and a suspension entry, each bit clear',
      'Rule 7: each entry is read from its own list, and neither bit is set, so the credential verifies and meets the requirement',
      [statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), statusEntry('suspension', SUSPENSION_LIST_URL, EXAMPLE_SUSPENSION_INDEX)]),
    clearVector('attestation-status-refresh',
      'A KYB credential with a status entry of the purpose refresh, naming a list the verifier cannot read',
      'Rule 7: an entry of the purpose refresh says nothing of whether the credential holds, so it is not read, and the credential verifies',
      statusEntry('refresh', UNSERVED_LIST_URL, 7)),
    clearVector('attestation-status-message',
      'A KYB credential with a status entry of the purpose message, naming a list the verifier cannot read',
      'Rule 7: an entry of the purpose message says nothing of whether the credential holds, so it is not read, and the credential verifies',
      { ...statusEntry('message', UNSERVED_LIST_URL, 7), statusSize: 2, statusMessage: [{ status: '0x0', message: 'active' }, { status: '0x1', message: 'pending' }] }),
    ruleVector('attestation-suspension-no-checker',
      'A KYB credential with a suspension entry, the vector giving the verifier no status lists and so no checker to read it',
      'Rule 7: a verifier with no checker for an entry\'s purpose cannot show the credential is not suspended, so it is configuration_error, which says nothing about the Entity',
      withStatus(statusEntry('suspension', SUSPENSION_LIST_URL, EXAMPLE_SUSPENSION_INDEX)), 'configuration_error'),
    ruleVector('attestation-status-other-type',
      'A KYB credential with a revocation status entry whose type is StatusList2021Entry, at an index whose bit is clear in its issuer\'s revocation list',
      'Rule 7: this version defines no reading of an entry of another type than BitstringStatusListEntry, so the verifier has no checker for it and cannot show the credential is not revoked: configuration_error, before any list is read, though the list it names is served and its bit is clear',
      withStatus({ ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), type: 'StatusList2021Entry' }), 'configuration_error',
      { statusLists: STATUS_LISTS }),
    clearVector('attestation-status-type-array-clear',
      'A KYB credential with a revocation status entry whose type is ["ExtraStatusEntry", "BitstringStatusListEntry"], at an index whose bit is clear in its issuer\'s revocation list',
      'Rule 7: an entry whose type lists BitstringStatusListEntry, in any position, is read as one, so this revocation entry is read, its bit is clear, and the credential verifies and meets the requirement',
      { ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), type: ['ExtraStatusEntry', 'BitstringStatusListEntry'] }),
    ruleVector('attestation-status-type-array-revoked',
      'The same entry at an index whose bit is set in its issuer\'s revocation list',
      'Rule 7: the entry is read as a BitstringStatusListEntry of the purpose revocation, and its bit is set, so it is attestation_revoked',
      withStatus({ ...statusEntry('revocation', REVOCATION_LIST_URL, REVOKED_INDEX), type: ['ExtraStatusEntry', 'BitstringStatusListEntry'] }), 'attestation_revoked',
      { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-other-type-array',
      'A KYB credential with a revocation status entry whose type is ["StatusList2021Entry", "ExtraStatusEntry"], at an index whose bit is clear in its issuer\'s revocation list',
      'Rule 7: an entry whose type does not list BitstringStatusListEntry is one this version defines no reading of, so the verifier has no checker for it: configuration_error, before any list is read',
      withStatus({ ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), type: ['StatusList2021Entry', 'ExtraStatusEntry'] }), 'configuration_error',
      { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-other-purpose',
      'A KYB credential with a BitstringStatusListEntry of the purpose "expiry", which Bitstring Status List v1.0 lets an issuer name and does not define, at an index whose bit is clear in its issuer\'s revocation list',
      'Rule 7: this version defines no reading of a purpose other than revocation, suspension, refresh and message, so the verifier has no checker for it: configuration_error, before any list is read',
      withStatus(statusEntry('expiry', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX)), 'configuration_error', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-other-type-refresh',
      'A KYB credential with a status entry whose type is StatusList2021Entry and whose statusPurpose is refresh, naming a list the verifier cannot read',
      'Rule 7(a): only a BitstringStatusListEntry of the purpose refresh or message is left unread, since what a purpose means is for the entry\'s type to define, so this entry has no checker: configuration_error, before any list is read',
      withStatus({ ...statusEntry('refresh', UNSERVED_LIST_URL, 7), type: 'StatusList2021Entry' }), 'configuration_error', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-other-type-no-purpose',
      'A KYB credential with a status entry whose type is StatusList2021Entry and which states no statusPurpose, at an index whose bit is clear in its issuer\'s revocation list',
      'Rule 7(a): an entry of another type than BitstringStatusListEntry is never left unread for stating no purpose, so this entry has no checker: configuration_error, before any list is read',
      withStatus(withoutMember({ ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), type: 'StatusList2021Entry' }, 'statusPurpose')), 'configuration_error', { statusLists: STATUS_LISTS }),
    ruleVector('attestation-status-revoked-then-other-type',
      'A KYB credential with a revocation entry whose bit is set in its issuer\'s revocation list, then a revocation entry whose type is StatusList2021Entry',
      'Rule 7(b): whether the verifier has a checker for each entry is decided before any list is read, so the second entry makes the credential configuration_error, and the set bit of the first is never read',
      withStatus([statusEntry('revocation', REVOCATION_LIST_URL, REVOKED_INDEX), { ...statusEntry('revocation', REVOCATION_LIST_URL, EXAMPLE_REVOCATION_INDEX), type: 'StatusList2021Entry' }]),
      'configuration_error', { statusLists: STATUS_LISTS, referenceOnly: RULE7_ORDER }),
    ruleVector('attestation-status-list-other-issuer',
      'A KYB credential with a revocation entry at an index whose bit is clear in the list served at its URL, a list another party issued and signed under its own key',
      'Rule 7: an entry is read only from a list whose keeper is the credential\'s issuer, the verifier\'s configuration binding its URL to no other, and this list\'s issuer is another party, so it may not answer for the credential: status_signer_untrusted, though its proof verifies and the bit is clear',
      withStatus(statusEntry('revocation', OTHER_ISSUER_LIST_URL, EXAMPLE_REVOCATION_INDEX)), 'status_signer_untrusted',
      { statusLists: { [OTHER_ISSUER_LIST_URL]: statusList(OTHER_ISSUER_LIST_URL, 'revocation', [], FORGER) } }),
    ruleVector('attestation-status-list-forged',
      'A KYB credential with a revocation entry at an index whose bit is clear in the list served at its URL, a list that names the KYB issuer as its issuer and is signed by another party under its own key',
      'Rule 7: the list is held to its keeper by the issuer it names, which counts only once its proof verifies under a key that issuer lists, and this proof is under a key of another DID, so it may not answer for the credential: status_signer_untrusted, though it names the keeper and the bit is clear',
      withStatus(statusEntry('revocation', FORGED_LIST_URL, EXAMPLE_REVOCATION_INDEX)), 'status_signer_untrusted',
      { statusLists: { [FORGED_LIST_URL]: statusList(FORGED_LIST_URL, 'revocation', [], FORGER, KYB_ISSUER.did) } }),
    ruleVector('attestation-status-list-jwt',
      'A KYB credential with a revocation entry at an index whose bit is clear in the list served at its URL, a list the KYB issuer, its keeper, secured as a compact JWT of the type vc+jwt signed under its own key',
      'Rule 7: a list is read as a credential as an object with its proof embedded, as SPEC.md §6.6 reads one, so a list secured otherwise, as a JWT, is one whose proof does not verify: status_signer_untrusted, which asking again will not change, never the transient status_unavailable, though its signature verifies and the bit is clear',
      withStatus(statusEntry('revocation', JWT_LIST_URL, EXAMPLE_REVOCATION_INDEX)), 'status_signer_untrusted',
      { statusLists: { [JWT_LIST_URL]: jwtStatusList(JWT_LIST_URL, 'revocation', []) } }),
    ruleVector('attestation-status-list-jwt-whitespace',
      'The same entry, its list served as the same compact JWT with a line feed and a space before it and a space, a carriage return and a line feed after it',
      'Rule 7(d): a list is served as a compact JWT when what is served, the JSON whitespace around it removed, is one, so this list is status_signer_untrusted, never the transient status_unavailable of a body that is not JSON',
      withStatus(statusEntry('revocation', JWT_LIST_URL, EXAMPLE_REVOCATION_INDEX)), 'status_signer_untrusted',
      { statusLists: { [JWT_LIST_URL]: `\n ${jwtStatusList(JWT_LIST_URL, 'revocation', [])} \r\n` } }),
    ruleVector('attestation-status-list-jwt-no-break-space',
      'The same entry, its list served as the same compact JWT after a NO-BREAK SPACE (U+00A0)',
      'Rule 7(d): only JSON whitespace (RFC 8259 §2) is removed from around what is served, and U+00A0 is none, so what is served is neither a compact JWT nor JSON: a list that could not be read, status_unavailable, never status_signer_untrusted',
      withStatus(statusEntry('revocation', JWT_LIST_URL, EXAMPLE_REVOCATION_INDEX)), 'status_unavailable',
      { statusLists: { [JWT_LIST_URL]: ` ${jwtStatusList(JWT_LIST_URL, 'revocation', [])}` } }),
    ruleVector('attestation-status-list-jwt-json-string',
      'The same entry, its list served as the JSON string whose value is the same compact JWT',
      'Rule 7(d): a list is served as a compact JWT when the JSON string it is, is one, so this list is status_signer_untrusted, never the transient status_unavailable of a body that is not a JSON object',
      withStatus(statusEntry('revocation', JWT_LIST_URL, EXAMPLE_REVOCATION_INDEX)), 'status_signer_untrusted',
      { statusLists: { [JWT_LIST_URL]: JSON.stringify(jwtStatusList(JWT_LIST_URL, 'revocation', [])) } }),
    ruleVector('attestation-status-list-http',
      `A KYB credential with a revocation entry at an index whose bit is clear in the list its issuer signed and the vector serves at ${HTTP_LIST_URL}, an http URL the verifier's configuration does not bind`,
      'Rule 7(d) and SPEC.md §6.6: a verifier reads no list over http that its own configuration does not bind, so it refuses the URL for its scheme before any request: host_refused (Appendix D.6), which asking again will not change, though the list is served and its bit is clear',
      withStatus(statusEntry('revocation', HTTP_LIST_URL, EXAMPLE_REVOCATION_INDEX)), 'host_refused',
      { statusLists: { [HTTP_LIST_URL]: statusList(HTTP_LIST_URL, 'revocation', []) } }),
  ];
}

/** §9.2: a capability credential lists the capability context right after its base context. */
function capabilityVectors(): ConformanceVector[] {
  const capabilityVector = (id: string, description: string, reason: string, vc: Record<string, unknown>, verified: string[]): ConformanceVector =>
    vector(id, description, reason, {
      card: { ...AGENT, capabilities: [{ name: 'payments.transfer', attestations: [{ vc }] }] },
      trustedIssuers: [CAPABILITY_ISSUER.did],
      expected: { attestations: [], verifiedCapabilities: verified },
    });
  return [
    capabilityVector('capability-credential-context',
      'A capability credential for payments.transfer from a trusted issuer, listing the capability context right after the base context',
      'SPEC-ENTITY-CARD.md §9.2: the credential verifies, so payments.transfer is a verified capability',
      capabilityCredential([VC_V2, CAPABILITY_CONTEXT]), ['payments.transfer']),
    capabilityVector('capability-credential-no-context',
      'The same capability credential, signed without the capability context in its @context',
      'SPEC-ENTITY-CARD.md §9.2: a capability credential lists the capability context, which defines its type and capability, so this one does not verify and payments.transfer stays self-declared; the Card is still accepted, at L1',
      capabilityCredential([VC_V2]), []),
    capabilityVector('capability-credential-context-appended',
      'The same capability credential signed without the capability context, which was appended to its @context after signing, its proof\'s @context as signed',
      'SPEC-ENTITY-CARD.md §9.2 holds a capability credential to §4.1.2 rule 1: its proof states another @context than the credential, so the capability context is not signed and the credential is attestation_malformed; payments.transfer stays self-declared, and the Card is still accepted, at L1',
      { ...capabilityCredential([VC_V2]), '@context': [VC_V2, CAPABILITY_CONTEXT] }, []),
    capabilityVector('capability-credential-untrusted-issuer',
      'A capability credential for payments.transfer, with the capability context, from an issuer the verifier does not trust, signed under that issuer\'s own key',
      'SPEC-ENTITY-CARD.md §9.2 and §9.5: a capability credential counts only from an issuer the verifier trusts, so this one is untrusted_issuer and payments.transfer stays self-declared; the Card is still accepted, at L1',
      capabilityCredential([VC_V2, CAPABILITY_CONTEXT], { issuer: FORGER }), []),
    capabilityVector('capability-credential-other-entity',
      'A capability credential for payments.transfer from the trusted issuer, about another Entity than the Card\'s',
      'SPEC-ENTITY-CARD.md §9.2: a capability credential\'s credentialSubject.id is the Card\'s id, so one copied from another Entity\'s Card does not verify, and payments.transfer stays self-declared',
      capabilityCredential([VC_V2, CAPABILITY_CONTEXT], { subject: { id: OTHER_ENTITY, capability: 'payments.transfer' } }), []),
    capabilityVector('capability-credential-other-capability',
      'A credential from the trusted issuer about the Entity that attests the capability payments.refund, listed for payments.transfer',
      'SPEC-ENTITY-CARD.md §9.2: a capability credential attests the capability it is listed for, so this one does not verify for payments.transfer, which stays self-declared',
      capabilityCredential([VC_V2, CAPABILITY_CONTEXT], { subject: { id: ENTITY_DID, capability: 'payments.refund' } }), []),
    capabilityVector('capability-credential-expired',
      'A capability credential for payments.transfer from the trusted issuer whose validUntil is before the verifier\'s clock',
      'SPEC-ENTITY-CARD.md §9.2 holds a capability credential to §4.1.2 rule 6, so this one is attestation_expired, and payments.transfer stays self-declared',
      capabilityCredential([VC_V2, CAPABILITY_CONTEXT], { end: ENDED }), []),
  ];
}

/** The five steps of deciding a requirement, a requirement the Card need not meet, and the caller. */
async function decisionVectors(): Promise<ConformanceVector[]> {
  const untrusted: Attestation = [KYB, objectCredential(kyb({ issuer: FORGER }))];
  const expired: Attestation = [KYB, objectCredential(kyb({ end: ENDED }))];
  const unreadableStatus: Attestation = [KYB, objectCredential(kyb({ status: statusEntry('revocation', UNSERVED_LIST_URL, 7) }))];
  const unreadable: Attestation = [KYB, objectCredential(kyb({ contexts: [ATTESTATION_CONTEXT, VC_V2] }))];
  const valid: Attestation = [KYB, objectCredential(kyb())];
  const otherParty = { id: SOMEONE_ELSE, provider: 'Example KYB' };
  /** The agent's Card naming its responsible party, with a revocation entry at a list no vector serves. */
  const revocable = { ...ACCOUNTABLE, revocation: { statusListCredential: CARD_LIST_URL, statusListIndex: String(CARD_INDEX) } };
  /** The Entity's revocation list of its Cards, the Card's bit set, served with the DID document that lists its key. */
  const cardList = {
    statusLists: { ...STATUS_LISTS, [CARD_LIST_URL]: statusList(CARD_LIST_URL, 'revocation', [CARD_INDEX], ENTITY) },
    didDocuments: ENTITY_DOCUMENTS,
  };
  return [
    vector('attestation-required-none-could-meet',
      'A required KYB credential of the Entity, the Card carrying one from an issuer the requirement does not name',
      'Step 5 of deciding a requirement: the attestation is untrusted_issuer, and from no issuer the requirement names it could not have met it, so the requirement is attestation_required, not its code, and the Card is refused with it',
      {
        card: card(AGENT, [untrusted]),
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [refused('untrusted_issuer')], requiredAttestations: [notMet('attestation_required')], code: 'attestation_required' },
      }),
    vector('attestation-optional-none-could-meet',
      'The same Card, the requirement stated with required false',
      'A requirement whose required is false is decided and reported as any other, attestation_required here, and refuses nothing, so the Card is accepted',
      {
        card: card(AGENT, [untrusted]),
        requireAttestations: [kybOfEntity(false)],
        expected: { attestations: [refused('untrusted_issuer')], requiredAttestations: [notMet('attestation_required')] },
      }),
    vector('attestation-required-transient-first',
      'A required KYB credential of the Entity, the Card carrying two that could have met it: an expired one, then one whose revocation list cannot be read',
      'Step 5: of the candidates, the first whose code is transient decides, status_unavailable, since asking again may meet the requirement; the Card is refused with it',
      {
        card: card(AGENT, [expired, unreadableStatus]),
        requireAttestations: [kybOfEntity()],
        statusLists: STATUS_LISTS,
        expected: {
          attestations: [refused('attestation_expired'), refused('status_unavailable')],
          requiredAttestations: [notMet('status_unavailable')],
          code: 'status_unavailable',
        },
      }),
    vector('attestation-optional-transient-first',
      'The same Card, the requirement stated with required false',
      'Step 5: the requirement is not met, with status_unavailable, the first transient candidate\'s code, not attestation_expired, the first candidate\'s; it refuses nothing',
      {
        card: card(AGENT, [expired, unreadableStatus]),
        requireAttestations: [kybOfEntity(false)],
        statusLists: STATUS_LISTS,
        expected: { attestations: [refused('attestation_expired'), refused('status_unavailable')], requiredAttestations: [notMet('status_unavailable')] },
      }),
    vector('attestation-required-status-unreadable-then-revoked',
      'A required KYB credential of the Entity, the Card carrying one with two revocation entries: first one at a list the vector does not serve, then one whose bit is set in its issuer\'s revocation list',
      'Rule 7 and step 5: the first set bit is the verdict, though the entry before it could not be read, so the attestation is attestation_revoked, and the requirement and the Card take that code, which is not transient, never status_unavailable, which would tell the relying party to ask again about a credential its issuer has revoked',
      {
        card: card(AGENT, [[KYB, objectCredential(kyb({
          status: [statusEntry('revocation', UNSERVED_LIST_URL, REVOKED_INDEX), statusEntry('revocation', REVOCATION_LIST_URL, REVOKED_INDEX)],
        }))]]),
        requireAttestations: [kybOfEntity()],
        statusLists: STATUS_LISTS,
        expected: { attestations: [refused('attestation_revoked')], requiredAttestations: [notMet('attestation_revoked')], code: 'attestation_revoked' },
      }),
    vector('attestation-required-non-transient-first',
      'An agent\'s Card that binds its responsible party, under two required requirements: first a KYC credential of the responsible party from did:web:kyc.example, whose DID document the vector does not serve, which the Card carries, then a KYB credential of the Entity, which it does not carry',
      '§11.1 step 6: a Card that is not ok carries the code of the first refusal that is not transient, so attestation_required, the second requirement\'s, not did_unavailable, the first\'s, which comes first but which asking again may lift',
      {
        card: card(ACCOUNTABLE, [[KYC, signed(
          objectDocument(kyc({ issuerDid: UNSERVED_KYC_ISSUER, subject: { id: OWNER, verificationLevel: 'IAL2', provider: 'Example KYC' } })),
          KYC_ISSUER,
          `${UNSERVED_KYC_ISSUER}#key-1`,
        )]]),
        accountability: BOUND,
        requireAttestations: [{ ...kycOfEntity(), subject: 'responsibleParty', issuers: [UNSERVED_KYC_ISSUER] }, kybOfEntity()],
        expected: {
          attestations: [refused('did_unavailable')],
          requiredAttestations: [notMet('did_unavailable'), notMet('attestation_required')],
          code: 'attestation_required',
        },
      }),
    vector('attestation-card-code-requirement-before-transient-revocation',
      'An agent\'s Card that states a revocation entry whose list cannot be read, under a required KYB requirement it carries no credential to meet',
      '§11.1 step 6: the Card carries the code of the first refusal that is not transient, in the order step 3, step 4, then each requirement, so attestation_required, the requirement\'s, not status_unavailable, step 4\'s, which comes first but which asking again may lift',
      {
        card: card({ ...AGENT, revocation: revocable.revocation }, []),
        requireAttestations: [kybOfEntity()],
        statusLists: STATUS_LISTS,
        expected: { attestations: [], requiredAttestations: [notMet('attestation_required')], code: 'attestation_required' },
      }),
    vector('attestation-card-code-accountability-before-requirement',
      'An agent\'s Card whose accountability check refuses its responsible party, under a required KYB requirement it carries no credential to meet',
      '§11.1 step 6: step 3 comes before each requirement, and neither refusal is transient, so the Card carries claim_unverified, its accountability\'s, not attestation_required',
      {
        card: card(ACCOUNTABLE, []),
        accountability: JOIN_BROKEN,
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [], requiredAttestations: [notMet('attestation_required')], code: 'claim_unverified' },
      }, { referenceOnly: CARD_ORDER }),
    vector('attestation-card-code-unreadable-entry-before-requirement',
      'An agent\'s Card whose revocation entry names its list with the relative URL "/status/cards", under a required KYB requirement it carries no credential to meet',
      '§11.1 step 4: the checker cannot read an entry whose statusListCredential is not an absolute URL, which is decided before its list is read, so the Card is delegation_malformed, which is not transient, and step 6 gives the Card that code, step 4 coming before each requirement',
      {
        card: card({ ...AGENT, revocation: { ...revocable.revocation, statusListCredential: '/status/cards' } }, []),
        requireAttestations: [kybOfEntity()],
        statusLists: STATUS_LISTS,
        expected: { attestations: [], requiredAttestations: [notMet('attestation_required')], code: 'delegation_malformed' },
      }, { referenceOnly: CARD_ENTRY_ORDER }),
    vector('attestation-card-code-entry-size-before-requirement',
      'An agent\'s Card whose revocation entry states a statusSize of 2, under a required KYB requirement it carries no credential to meet',
      '§11.1 step 4: the checker cannot read an entry whose statusSize is not 1, as rule 7(c) says of a credential\'s, which is decided before its list is read, so the Card is delegation_malformed, and step 6 gives the Card that code',
      {
        card: card({ ...AGENT, revocation: { ...revocable.revocation, statusSize: 2 } }, []),
        requireAttestations: [kybOfEntity()],
        statusLists: STATUS_LISTS,
        expected: { attestations: [], requiredAttestations: [notMet('attestation_required')], code: 'delegation_malformed' },
      }, { referenceOnly: CARD_ENTRY_ORDER }),
    vector('attestation-card-code-entry-index-too-large-before-requirement',
      'An agent\'s Card whose revocation entry states the statusListIndex "9007199254740992", 2^53, under a required KYB requirement it carries no credential to meet',
      '§11.1 step 4: the checker cannot read an entry whose index is past 2^53 - 1, as rule 7(c) and SPEC.md §6.6 say of any entry, which is decided before its list is read, so the Card is delegation_malformed, and step 6 gives the Card that code, step 4 coming before each requirement',
      {
        card: card({ ...AGENT, revocation: { ...revocable.revocation, statusListIndex: '9007199254740992' } }, []),
        requireAttestations: [kybOfEntity()],
        statusLists: STATUS_LISTS,
        expected: { attestations: [], requiredAttestations: [notMet('attestation_required')], code: 'delegation_malformed' },
      }, { referenceOnly: CARD_ENTRY_ORDER }),
    vector('attestation-optional-read-candidate-first',
      'A KYB credential that cannot be read, then an expired one, both candidates for a requirement the Card need not meet',
      'Step 5: with no transient candidate, the first whose credential was read to be about the requirement\'s party and from one of its issuers, the requirement naming no minLevel, decides: attestation_expired, not attestation_malformed',
      {
        card: card(AGENT, [unreadable, expired]),
        requireAttestations: [kybOfEntity(false)],
        expected: { attestations: [refused('attestation_malformed'), refused('attestation_expired')], requiredAttestations: [notMet('attestation_expired')] },
      }, { referenceOnly: 'which of two candidates, neither transient, gives the requirement its code is the order the reference takes them in' }),
    vector('attestation-required-unread-other-party',
      'A required KYB credential of the Entity, the Card carrying one from the trusted KYB issuer about did:web:someone-else.example, no party of the Card, that states, beside its validFrom and validUntil, the VC Data Model 1.1 member expirationDate',
      'Step 5: a credential that breaks rule 1 could not be read to state its subject, its issuer or its level, so it is a candidate whatever party it names, and the requirement and the Card take its code, attestation_malformed. It is also about no party of the Card, so no issuer is trusted for it (rules 3 and 4), and the attestation, the requirement and the Card may take attestation_subject_mismatch or untrusted_issuer instead',
      {
        card: card(AGENT, [[KYB, signed({ ...objectDocument(kyb({ subject: otherParty })), expirationDate: VALID_UNTIL }, KYB_ISSUER)]]),
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [refused('attestation_malformed')], requiredAttestations: [notMet('attestation_malformed')], code: 'attestation_malformed' },
      }, { allowed: { attestations: [UNREAD_OTHER_PARTY], requiredAttestations: [UNREAD_OTHER_PARTY], code: UNREAD_OTHER_PARTY } }),
    vector('attestation-required-read-other-party',
      'The same Card, its credential stating no expirationDate and listing another context between the base context and the attestation context',
      'Step 5: a credential that keeps rule 1 was read to state its subject, whichever later rule it broke, and this one is about another party than the Entity, so it is no candidate: the attestation is attestation_malformed, by rule 2, or attestation_subject_mismatch or untrusted_issuer by rules 3 and 4, which it breaks too, and the requirement and the Card are attestation_required',
      {
        card: card(AGENT, [[KYB, objectCredential(kyb({ subject: otherParty, contexts: [VC_V2, OTHER_CONTEXT, ATTESTATION_CONTEXT] }))]]),
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [refused('attestation_malformed')], requiredAttestations: [notMet('attestation_required')], code: 'attestation_required' },
      }, { allowed: { attestations: [UNREAD_OTHER_PARTY] } }),
    vector('attestation-optional-below-level',
      'A human\'s KYC credential at IAL1 that verifies, a requirement asking for IAL2 or above',
      'Step 5: the attestation verified but is below the requirement\'s level, so it could not have met it: the attestation is reported verified, and the requirement is attestation_required',
      {
        card: card(HUMAN, [[KYC, objectCredential(kyc({ subject: { id: PERSON.did, verificationLevel: 'IAL1' } }))]]),
        requireAttestations: [kycOfEntity(false)],
        expected: { attestations: [VERIFIED], requiredAttestations: [notMet('attestation_required')] },
      }),
    vector('attestation-optional-below-level-expired',
      'A human\'s KYC credential at IAL1 whose validUntil has passed, a requirement the Card need not meet asking for IAL2 or above',
      'Step 5: a credential read to state a level below the requirement\'s minLevel could not have met it, so it is no candidate, whatever rule it broke: the attestation is attestation_expired, and the requirement is attestation_required, not that code',
      {
        card: card(HUMAN, [[KYC, objectCredential(kyc({ subject: { id: PERSON.did, verificationLevel: 'IAL1', provider: 'Example KYC' }, end: ENDED }))]]),
        requireAttestations: [kycOfEntity(false)],
        expected: { attestations: [refused('attestation_expired')], requiredAttestations: [notMet('attestation_required')] },
      }),
    vector('attestation-not-asked-kind',
      'An agent\'s Card carrying a KYB credential and a KYC credential, the relying party requiring only a KYB credential',
      'Not checked: an attestation of a kind no requirement names is not checked, and is reported so, with no code, though a KYC credential could not be about an agent',
      {
        card: card(AGENT, [valid, [KYC, objectCredential(kyc({ subject: { id: ENTITY_DID, verificationLevel: 'IAL2' } }))]]),
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [VERIFIED, NOT_CHECKED], requiredAttestations: [met()] },
      }),
    vector('attestation-not-asked-party',
      'An agent\'s Card carrying a KYB credential of the Entity and one of its bound responsible party, the relying party requiring only the Entity\'s',
      'Not checked: a credential about the responsible party, where no requirement of its kind names that party, is not checked and has no code',
      {
        card: card(ACCOUNTABLE, [valid, [KYB, objectCredential(partyKyb())]]),
        accountability: BOUND,
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [VERIFIED, NOT_CHECKED], requiredAttestations: [met()] },
      }),
    vector('attestation-for-caller',
      'A met KYB requirement, the call carrying a proof that verifies by the Card\'s own DID',
      'A met requirement speaks for the caller when its proof verified and its DID is the Card\'s id: forCaller is true',
      {
        card: card(AGENT, [valid]),
        requireAttestations: [kybOfEntity()],
        callerProof: await callerProof(ENTITY_DID, KID, ENTITY_KEY),
        expected: { attestations: [VERIFIED], requiredAttestations: [met(true)] },
      }),
    vector('attestation-not-for-caller',
      'The same met requirement, the call carrying a proof that verifies by another DID, which presents a Card that is not its own',
      'A Card is public: a proof by another DID than the Card\'s id does not make a met requirement speak for the caller, so forCaller is false',
      {
        card: card(AGENT, [valid]),
        requireAttestations: [kybOfEntity()],
        callerProof: await callerProof(OTHER_CALLER.did, OTHER_CALLER.kid, privateJwkOf(OTHER_CALLER)),
        expected: { attestations: [VERIFIED], requiredAttestations: [met(false)] },
      }),
    vector('attestation-for-caller-host-case',
      'A met KYB requirement on the Card of the agent did:web:example.com, the call carrying a proof that verifies by did:web:Example.com, the same DID with its host\'s first letter in upper case',
      'A met requirement speaks for the caller when its proof verified and its DID is the Card\'s id, compared as §11.1 step 2 compares them, a did:web DID\'s host in any case: forCaller is true',
      {
        card: card(HOST_AGENT, [[KYB, objectCredential(kyb({ subject: { id: HOST_ENTITY, provider: 'Example KYB' } }))]]),
        requireAttestations: [kybOfEntity()],
        callerProof: await callerProof(HOST_ENTITY_UPPER, `${HOST_ENTITY_UPPER}#key-1`, privateJwkOf(HOST_ENTITY_KEY)),
        expected: { attestations: [VERIFIED], requiredAttestations: [met(true)] },
      }),
    vector('attestation-responsible-party-met',
      'A required KYB credential of the responsible party, which the accountability check binds, from the issuer trusted for it',
      'Step 4: the Card binds its responsible party, and a credential about it from an issuer the requirement names verified, so the requirement is met',
      {
        card: card(ACCOUNTABLE, [[KYB, objectCredential(partyKyb())]]),
        accountability: BOUND,
        requireAttestations: [kybOfParty()],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    vector('attestation-responsible-party-unbound',
      'The same Card and credential, the accountability check refusing the responsible party because the chain\'s leaf invoker is not the proof\'s DID',
      'Step 1: a check decided the Card does not bind its responsible party, so the credential about it is attestation_subject_mismatch and the requirement attestation_required; the Card is refused by its accountability, claim_unverified, or by the requirement, which §11.1 step 6 takes after it but which is not transient either',
      {
        card: card(ACCOUNTABLE, [[KYB, objectCredential(partyKyb())]]),
        accountability: JOIN_BROKEN,
        requireAttestations: [kybOfParty()],
        expected: { attestations: [refused('attestation_subject_mismatch')], requiredAttestations: [notMet('attestation_required')], code: 'claim_unverified' },
      }, { allowed: { code: ['attestation_required', 'claim_unverified'] } }),
    vector('attestation-responsible-party-undecided',
      'The same Card and credential, the Card stating a revocation entry whose list cannot be read',
      'Step 2: whether the Card binds its responsible party could not be decided, so the credential about it and the requirement both carry status_unavailable, the code of the check that could not decide, never attestation_subject_mismatch',
      {
        card: card(revocable, [[KYB, objectCredential(partyKyb())]]),
        accountability: BOUND,
        requireAttestations: [kybOfParty()],
        statusLists: STATUS_LISTS,
        expected: { attestations: [refused('status_unavailable')], requiredAttestations: [notMet('status_unavailable')], code: 'status_unavailable' },
      }),
    vector('attestation-responsible-party-card-revoked',
      `The same Card and credential, the Entity's revocation list served, signed under the key its DID document lists, with the Card's bit, ${CARD_INDEX}, set`,
      'Subject and step 1: the Card\'s own revocation check refused it, which decides that the Card does not bind its responsible party, so the credential about the party is attestation_subject_mismatch, the requirement attestation_required, and the Card delegation_revoked, step 4 coming before each requirement, or attestation_required, which is not transient either',
      {
        card: card(revocable, [[KYB, objectCredential(partyKyb())]]),
        accountability: BOUND,
        requireAttestations: [kybOfParty()],
        ...cardList,
        expected: { attestations: [refused('attestation_subject_mismatch')], requiredAttestations: [notMet('attestation_required')], code: 'delegation_revoked' },
      }, { allowed: { code: ['attestation_required', 'delegation_revoked'] } }),
    vector('attestation-responsible-party-card-index-past-end',
      `The same Card and credential, the Card's revocation entry at index ${LIST_BYTES * 8}, the first past the end of the Entity's list of ${LIST_BYTES * 8} entries, which is served with bit ${CARD_INDEX} set`,
      'Subject and step 1: an index past the end of the list names no bit, and no later read changes that, so the Card\'s revocation check refused it with delegation_malformed, which decides that the Card does not bind its responsible party: the credential about the party is attestation_subject_mismatch, the requirement attestation_required, and the Card delegation_malformed, or attestation_required, which is not transient either',
      {
        card: card({ ...revocable, revocation: { ...revocable.revocation, statusListIndex: String(LIST_BYTES * 8) } }, [[KYB, objectCredential(partyKyb())]]),
        accountability: BOUND,
        requireAttestations: [kybOfParty()],
        ...cardList,
        expected: { attestations: [refused('attestation_subject_mismatch')], requiredAttestations: [notMet('attestation_required')], code: 'delegation_malformed' },
      }, { allowed: { code: ['attestation_required', 'delegation_malformed'] } }),
    vector('attestation-responsible-party-card-list-http',
      `The same Card and credential, the Card's revocation entry naming its list over http, ${CARD_LIST_URL.replace('https:', 'http:')}, which the vector serves, its bit clear`,
      'Subject and step 2: the verifier\'s own policy refuses a list over http, host_refused, which says it could not decide, as a transient code or configuration_error does, so whether the Card binds its responsible party is undecided: the credential about the party, the requirement and the Card carry host_refused, never attestation_subject_mismatch',
      {
        card: card({ ...revocable, revocation: { ...revocable.revocation, statusListCredential: CARD_LIST_URL.replace('https:', 'http:') } }, [[KYB, objectCredential(partyKyb())]]),
        accountability: BOUND,
        requireAttestations: [kybOfParty()],
        statusLists: { ...STATUS_LISTS, [CARD_LIST_URL.replace('https:', 'http:')]: statusList(CARD_LIST_URL.replace('https:', 'http:'), 'revocation', [], ENTITY) },
        didDocuments: ENTITY_DOCUMENTS,
        expected: { attestations: [refused('host_refused')], requiredAttestations: [notMet('host_refused')], code: 'host_refused' },
      }),
    vector('attestation-responsible-party-no-accountability-verifier',
      'The same Card and credential, the Card\'s revocation list not served, the vector giving no accountability, so the verifier has no means to check the responsible party',
      'Subject and step 2: neither check could decide whether the Card binds its responsible party, the accountability check for want of configuration and the revocation check for now, so the credential, the requirement and the Card take configuration_error, the first of their codes that is not transient, never status_unavailable, since asking again will not bind the party',
      {
        card: card(revocable, [[KYB, objectCredential(partyKyb())]]),
        requireAttestations: [kybOfParty()],
        statusLists: STATUS_LISTS,
        expected: { attestations: [refused('configuration_error')], requiredAttestations: [notMet('configuration_error')], code: 'configuration_error' },
      }),
    vector('attestation-responsible-party-no-status-checker',
      'The same Card and credential, the verifier\'s accountability check getting no answer and the vector giving no status lists, so the verifier has no checker for the Card\'s revocation entry',
      'Subject and step 2: neither check could decide whether the Card binds its responsible party, the accountability check for now and the revocation check for want of configuration, so the credential, the requirement and the Card take configuration_error, the revocation check\'s code, though the accountability check comes first, since its code is transient and asking again will not bind the party',
      {
        card: card(revocable, [[KYB, objectCredential(partyKyb())]]),
        accountabilityUnanswered: true,
        requireAttestations: [kybOfParty()],
        expected: { attestations: [refused('configuration_error')], requiredAttestations: [notMet('configuration_error')], code: 'configuration_error' },
      }),
    vector('attestation-responsible-party-not-named',
      'A KYB requirement of the responsible party the Card need not meet, on a Card that names no responsible party',
      'Step 1: the Card names no responsible party, so the requirement is attestation_required; required false, it refuses nothing',
      {
        card: AGENT,
        requireAttestations: [kybOfParty(false)],
        expected: { attestations: [], requiredAttestations: [notMet('attestation_required')] },
      }),
    vector('attestation-responsible-party-is-id-bound',
      'An agent\'s Card naming its own id as its responsible party, which the accountability check binds, carrying a KYB credential about that DID from the issuer a required KYB requirement of the responsible party names',
      'Step 4: the credential is about the Card\'s responsible party, which is the Card\'s own id, and the Card binds it, so the requirement of the responsible party asks for it, and it verifies and meets that requirement',
      {
        card: card(SELF_ACCOUNTABLE, [[KYB, objectCredential(kyb({ issuer: PARTY_KYB_ISSUER }))]]),
        accountability: SELF_BOUND,
        requireAttestations: [kybOfParty()],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    vector('attestation-responsible-party-is-id-kind',
      'The same Card, the party bound, carrying a KYC credential about its id, the agent, from the issuer a KYC requirement of the responsible party the Card need not meet names',
      'About and step 3: a credential about the Card\'s id is held to the rule of its kind for the Entity, whichever party it is counted for, and a KYC credential cannot be about an agent, so it is attestation_subject_mismatch, though the Card binds that DID as its responsible party; the requirement names a responsible party that is the Card\'s own id, of a kind that cannot be about it, so it is attestation_required',
      {
        card: card(SELF_ACCOUNTABLE, [[KYC, objectCredential(kyc({ subject: { id: ENTITY_DID, verificationLevel: 'IAL2', provider: 'Example KYC' } }))]]),
        accountability: SELF_BOUND,
        requireAttestations: [{ ...kycOfEntity(false), subject: 'responsibleParty' }],
        expected: { attestations: [refused('attestation_subject_mismatch')], requiredAttestations: [notMet('attestation_required')] },
      }),
    vector('attestation-responsible-party-is-id-unbound',
      'The same Card, the accountability check refusing it because the chain\'s leaf invoker is not the proof\'s DID, carrying two KYB credentials about its id: one from the issuer a required KYB requirement of the Entity names, then one from the issuer a KYB requirement of the responsible party the Card need not meet names',
      'An attestation about the Card\'s id counts for the Entity whether or not the Card binds it, from the issuers the requirements of its kind name for either party that DID is, so both verify and the Entity\'s requirement is met; steps 1 and 2 hold the responsible party\'s requirement to the binding even where the party is the Card\'s own id, so it is attestation_required; the Card is refused by its accountability',
      {
        card: card(SELF_ACCOUNTABLE, [[KYB, objectCredential(kyb())], [KYB, objectCredential(kyb({ issuer: PARTY_KYB_ISSUER }))]]),
        accountability: SELF_JOIN_BROKEN,
        requireAttestations: [kybOfEntity(), kybOfParty(false)],
        expected: {
          attestations: [VERIFIED, VERIFIED],
          requiredAttestations: [met(), notMet('attestation_required')],
          code: 'claim_unverified',
        },
      }),
  ];
}

/** A kind of attestation this version does not define, and the context that would define it. */
const MEMBERSHIP = 'ExampleMembershipCredential';
const MEMBERSHIP_CONTEXT = 'https://example.com/contexts/membership/v1';

/**
 * Not checked (§4.1.2): an attestation of a kind this version does not define is reported
 * `recognized: false` and not checked, with no code and nothing resolved for it, whatever the Card
 * carries beside it and whatever the relying party requires. Each credential here is from
 * {@link UNSERVED_WEB_ISSUER}, whose DID document no vector serves, so a verifier that resolved its
 * issuer would report `did_unavailable`, and each requirement beside it names that issuer too.
 */
function unrecognizedVectors(): ConformanceVector[] {
  const membership = signed(
    unsignedCredential({
      kind: MEMBERSHIP,
      issuer: KYB_ISSUER,
      issuerDid: UNSERVED_WEB_ISSUER,
      subject: { id: ENTITY_DID, memberOf: 'Example Guild' },
      contexts: [VC_V2, MEMBERSHIP_CONTEXT],
    }),
    KYB_ISSUER,
    UNSERVED_WEB_ISSUER_KEY,
  );
  const identityVerification = signed(
    unsignedCredential({
      kind: 'IdentityVerification',
      issuer: KYB_ISSUER,
      issuerDid: UNSERVED_WEB_ISSUER,
      subject: { id: PERSON.did, verificationLevel: 'IAL2', provider: 'Example KYC' },
    }),
    KYB_ISSUER,
    UNSERVED_WEB_ISSUER_KEY,
  );
  return [
    vector('attestation-unknown-kind-alone',
      'An agent\'s Card whose one attestation is of the kind ExampleMembershipCredential, from did:web:kyb.example, whose DID document the vector does not serve, the relying party stating no requirement',
      'Not checked: an attestation of a kind this version does not define is reported recognized false and not checked, with no code, and its issuer is not resolved; it refuses nothing, so the Card is accepted',
      {
        card: card(AGENT, [[MEMBERSHIP, membership]]),
        expected: { attestations: [UNRECOGNIZED], didResolutions: 0 },
      }),
    vector('attestation-unknown-kind-beside-met',
      'The same ExampleMembershipCredential attestation, then a KYB credential of the Entity that meets a required KYB requirement naming both the trusted KYB issuer and did:web:kyb.example',
      'Not checked: a kind this version does not define is never checked, even where a requirement of another kind trusts its issuer, so it is reported recognized false with no code, and the KYB credential beside it verifies and meets the requirement',
      {
        card: card(AGENT, [[MEMBERSHIP, membership], [KYB, objectCredential(kyb())]]),
        requireAttestations: [{ ...kybOfEntity(), issuers: [KYB_ISSUER.did, UNSERVED_WEB_ISSUER] }],
        expected: { attestations: [UNRECOGNIZED, VERIFIED], requiredAttestations: [met()] },
      }),
    vector('attestation-legacy-identity-verification',
      'A human\'s Card carrying an attestation of the kind IdentityVerification, which identity/card/v1.2.0 admitted, with the deprecated subject and issuer labels, its credential from did:web:kyb.example, beside a KYC requirement the Card need not meet that names that issuer',
      'Not checked: IdentityVerification is not a kind this version defines, so it is reported recognized false and not checked, with no code, and never counts as a KYC credential; the requirement has no candidate, so it is attestation_required, and the Card is accepted',
      {
        card: { ...HUMAN, attestations: [{ type: 'IdentityVerification', subject: PERSON.did, issuer: UNSERVED_WEB_ISSUER, vc: identityVerification }] },
        requireAttestations: [{ ...kycOfEntity(false), issuers: [UNSERVED_WEB_ISSUER] }],
        expected: { attestations: [UNRECOGNIZED], requiredAttestations: [notMet('attestation_required')], didResolutions: 0 },
      }),
  ];
}

/**
 * Valid KYC and KYB credentials, as objects and as JWTs, in both data models, and a VC Data Model
 * 1.1 one as an object that lists no data integrity context.
 */
function validVectors(): ConformanceVector[] {
  const forms = [
    ['object', objectCredential],
    ['jwt', jwtCredential],
  ] as const;
  const kinds = [
    ['kyb', 'An agent\'s KYB credential', AGENT, kyb, kybOfEntity()],
    ['kyc', 'A human\'s KYC credential at IAL2', HUMAN, kyc, kycOfEntity()],
  ] as const;
  return kinds.flatMap(([kind, what, base, spec, requirement]) =>
    forms.flatMap(([form, secure]) =>
      (['2.0', '1.1'] as const).map((model) =>
        vector(`attestation-${kind}-${form}-${model === '2.0' ? 'v2' : 'v1'}`,
          `${what} of VC Data Model ${model}, as ${form === 'object' ? 'an object with an eddsa-jcs-2022 proof' : model === '2.0' ? 'a JWT whose payload is the credential' : 'a VC-JWT holding it in its vc claim'}`,
          'Every rule of §4.1.2 holds, so the attestation verifies and meets the requirement, which does not speak for a caller with no proof',
          {
            card: card(base, [[kind === 'kyb' ? KYB : KYC, secure(spec({ model }))]]),
            requireAttestations: [requirement],
            expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
          }),
      ),
    ),
  ).concat(
    vector('attestation-kyb-object-v1-no-data-integrity-context',
      'An agent\'s KYB credential of VC Data Model 1.1, as an object with an eddsa-jcs-2022 proof, whose @context lists no data integrity context',
      'A 1.1 credential as an object SHOULD list the data integrity context (§4.1.2, Context), and one that does not is refused for nothing: every rule holds, so it verifies and meets the requirement',
      {
        card: card(AGENT, [[KYB, objectCredential(kyb({ model: '1.1', contexts: [VC_V1, ATTESTATION_CONTEXT] }))]]),
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    vector('attestation-kyb-object-unsafe-integer',
      'An agent\'s KYB credential as an object whose subject states a headcount of 9007199254740992, which is 2^53, the least integer above 2^53 - 1, its proof made over the RFC 8785 form that writes it digit for digit',
      'RFC 8785 §3.2.2.3 writes every finite number as ECMA-262 does, and only asks an issuer to avoid an integer beyond 2^53 (Appendix B), so a verifier must not refuse the credential for holding one (§4.1.2 rule 1): it verifies and meets the requirement',
      {
        card: card(AGENT, [[KYB, objectCredential(kyb({ subject: { id: ENTITY_DID, provider: 'Example KYB', headcount: UNSAFE_INTEGER } }))]]),
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
    vector('attestation-kyb-object-unsafe-integer-in-context',
      'An agent\'s KYB credential as an object whose third @context entry is an embedded object stating a revision of 9007199254740992, which is 2^53, its proof stating the same @context and made over the RFC 8785 form that writes it digit for digit',
      'Rule 1(h): a verifier must not refuse a credential for holding an integer beyond 2^53, wherever it holds one, and Context holds only the first two entries of @context, so the credential verifies and meets the requirement, never the transient runtime_error of a check that could not compare the proof\'s contexts with the credential\'s',
      {
        card: card(AGENT, [[KYB, objectCredential(kyb({ contexts: [VC_V2, ATTESTATION_CONTEXT, { ex: 'https://example.com/vocab#', revision: UNSAFE_INTEGER }] }))]]),
        requireAttestations: [kybOfEntity()],
        expected: { attestations: [VERIFIED], requiredAttestations: [met()] },
      }),
  );
}

/**
 * The vectors of `entity-card-attestation.json` and of the reference suite's file of the same name
 * by what each holds, in the files' order, each with the report the reference gives as its
 * `expectedReport`: a rule of SPEC-ENTITY-CARD.md §4.1.2 **Checks** (rules 3 and 4 together),
 * §9.2's capability credentials, **Deciding a requirement**, **Not checked**, and the valid
 * credentials. CONFORMANCE.md counts the vectors by these groups, and its test holds each count to
 * them. {@link cardAttestationVectorFile} and {@link cardAttestationReferenceFile} split them
 * between the two suites.
 */
export async function cardAttestationVectorGroups(): Promise<Record<CardAttestationVectorGroup, ConformanceVector[]>> {
  return {
    rule1: wellFormedVectors(),
    rule2: kindVectors(),
    rules3And4: partyAndIssuerVectors(),
    rule5: proofVectors(),
    rule6: windowVectors(),
    rule7: statusVectors(),
    capability: capabilityVectors(),
    decision: await decisionVectors(),
    notChecked: unrecognizedVectors(),
    valid: validVectors(),
  };
}

/** A group of {@link cardAttestationVectorGroups}. */
export type CardAttestationVectorGroup =
  | 'rule1' | 'rule2' | 'rules3And4' | 'rule5' | 'rule6' | 'rule7' | 'capability' | 'decision' | 'notChecked' | 'valid';

/** The split {@link vector} recorded for `made`, one of the vectors of {@link cardAttestationVectorGroups}. */
function splitOf(made: ConformanceVector): Split {
  const split = SPLITS.get(made);
  if (split === undefined) throw new Error(`${made.id} was not made by vector(), so how the suites split it is not known`);
  return split;
}

/** Whether only the reference suite holds `made`, one of the vectors of {@link cardAttestationVectorGroups}. */
export function isReferenceOnly(made: ConformanceVector): boolean {
  return splitOf(made).referenceOnly !== undefined;
}

/**
 * `exact`, the code the reference gives, as the normative suite holds it: the codes `allowed` lists,
 * in code-point order, with `transient` where they agree in it, or `exact` alone with its own.
 */
function normativeCode(exact: string, allowed: readonly string[] | undefined, where: string): { code: ExpectedCode; transient?: boolean } {
  if (allowed === undefined) return { code: exact, transient: transient(exact) };
  const codes = [...new Set(allowed)].sort();
  if (!codes.includes(exact)) throw new Error(`${where}: the codes the normative suite allows leave out the reference's, ${exact}`);
  if (codes.length < 2) throw new Error(`${where}: the normative suite allows no other code than the reference's`);
  return new Set(codes.map(transient)).size === 1 ? { code: codes, transient: transient(exact) } : { code: codes };
}

/**
 * What the normative suite holds a Card to, of `exact`, the reference's report of it: the codes
 * `allowed` gives where it gives them, and no `didResolutions`, since when a Verifier resolves an
 * issuer is not normative.
 */
function normativeReport(id: string, exact: ReferenceExpectation, allowed: Allowed): EntityCardExpectation {
  const coded = (code: string | undefined, where: string): string => {
    if (code === undefined) throw new Error(`${id}: ${where} has no code for the normative suite to allow others beside`);
    return code;
  };
  if ((allowed.attestations?.length ?? 0) > exact.attestations.length
    || (allowed.requiredAttestations?.length ?? 0) > (exact.requiredAttestations?.length ?? 0)) {
    throw new Error(`${id}: allows codes of an attestation or a requirement the Card does not have`);
  }
  const { didResolutions: _resolutions, ...report } = exact;
  const normative: EntityCardExpectation = {
    ...report,
    attestations: exact.attestations.map((attestation, index) => {
      const codes = allowed.attestations?.[index];
      if (codes === undefined) return attestation;
      const { code, transient: _transient, ...rest } = attestation;
      return { ...rest, ...normativeCode(coded(code, `attestation ${index}`), codes, `${id} attestation ${index}`) };
    }),
    ...(exact.requiredAttestations === undefined ? {} : {
      requiredAttestations: exact.requiredAttestations.map((requirement, index) => {
        const codes = allowed.requiredAttestations?.[index];
        if (codes === undefined) return requirement;
        if (requirement.met) throw new Error(`${id}: requirement ${index} is met, so it has no code`);
        return { met: false, ...normativeCode(requirement.code, codes, `${id} requirement ${index}`) };
      }),
    }),
  };
  if (allowed.code === undefined) return normative;
  const { code: _code, transient: _transient, ...rest } = normative;
  return { ...rest, ...normativeCode(coded(exact.code, 'the Card'), allowed.code, `${id} Card`) };
}

/**
 * The `entity-card-attestation.json` vector file, which the normative suite holds: each vector of
 * {@link cardAttestationVectorGroups} but those only the reference suite holds, with what the
 * normative suite holds its Card to as its `expectedReport`.
 */
export async function cardAttestationVectorFile(): Promise<VectorFile> {
  const vectors = Object.values(await cardAttestationVectorGroups()).flat()
    .filter((made) => !isReferenceOnly(made))
    .map((made) => ({ ...made, expectedReport: normativeReport(made.id, made.expectedReport as ReferenceExpectation, splitOf(made).allowed ?? {}) }));
  return { version: SUITE_VERSION, category: 'entity-card', vectors };
}

/**
 * The reference suite's `entity-card-attestation.json` (conformance/reference/, not normative): the
 * reference's report of each vector of the normative file whose `expectedReport` holds it to less,
 * and, whole, each vector only the reference suite holds, its `reason` saying why only it does.
 */
export async function cardAttestationReferenceFile(): Promise<ReferenceFile> {
  const all = Object.values(await cardAttestationVectorGroups()).flat();
  const reports = all.flatMap((made) => {
    if (isReferenceOnly(made)) return [];
    const exact = made.expectedReport as ReferenceExpectation;
    const same = JSON.stringify(normativeReport(made.id, exact, splitOf(made).allowed ?? {})) === JSON.stringify(exact);
    return same ? [] : [{ id: made.id, referenceReport: exact }];
  });
  return {
    version: SUITE_VERSION,
    category: 'entity-card',
    overlays: CARD_ATTESTATION_VECTOR_FILE,
    reports,
    vectors: all.filter(isReferenceOnly).map((made) => ({ ...made, reason: `${made.reason}. Only the reference suite holds it: ${splitOf(made).referenceOnly!}` })),
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  writeVectorFile(await cardAttestationVectorFile(), CARD_ATTESTATION_VECTOR_FILE);
  writeReferenceFile(await cardAttestationReferenceFile(), CARD_ATTESTATION_VECTOR_FILE);
}
