/**
 * One X.509 certificate read from its DER (RFC 5280 §4), to what an X.509-SVID verifier needs:
 * the bytes its signature covers, who issued it and to whom, when it is valid, its key, and the
 * extensions that say what it may do. Nothing is taken on trust here: the reader only says what
 * the certificate states, and `./x509-svid.ts` decides what that is worth.
 *
 * It reads strictly, through `./der.ts`, and refuses a certificate RFC 5280 has no CA issue:
 *
 * - not version 3, or with an issuer or subject unique ID (§4.1.2.8: a CA never writes one);
 * - a negative serial number, or a signature algorithm in the signed part that differs from the
 *   one outside it (§4.1.1.2);
 * - an extensions field with none in it, or one extension twice (§4.2);
 * - a key usage with no bit set (§4.2.1.3), a subject alternative name or extended key usage that
 *   lists nothing, or a general name of a type X.509 does not define;
 * - name constraints that constrain nothing (§4.2.1.10).
 *
 * And it reads DER as RFC 5280 has a certificate written in it (§4.1), with no reading of BER
 * beside: a `critical` FALSE written out where DER leaves its default out (X.690 §11.5); a key
 * usage with trailing zero bits (§11.2.2); and a time of a type its year is not written in
 * (§4.1.2.5) are each refused, though what they say is not in doubt. One default written out is
 * read: `cA` FALSE, as BoringSSL reads it (`pki/parse_certificate.cc`), since a FALSE written out
 * can only say the certificate is no CA, which leaving it out says too.
 */

import {
  DER_TAG,
  DerError,
  asciiText,
  elementAtIndex,
  elementsOf,
  hasBit,
  isTag,
  readBitString,
  readBoolean,
  readElement,
  readInteger,
  readNamedBits,
  readOctetString,
  readOid,
  readSmallInteger,
  readTime,
  sameBytes,
  type DerElement,
} from './der.js';

/** The bits of the key usage extension (RFC 5280 §4.2.1.3), in order. */
export const KEY_USAGE_BITS = [
  'digitalSignature',
  'nonRepudiation',
  'keyEncipherment',
  'dataEncipherment',
  'keyAgreement',
  'keyCertSign',
  'cRLSign',
  'encipherOnly',
  'decipherOnly',
] as const;

/** A bit of the key usage extension. */
export type KeyUsageBit = (typeof KEY_USAGE_BITS)[number];

/** Object identifiers of the extensions this reader decodes. */
export const EXTENSION_OID = {
  subjectKeyIdentifier: '2.5.29.14',
  keyUsage: '2.5.29.15',
  subjectAltName: '2.5.29.17',
  basicConstraints: '2.5.29.19',
  nameConstraints: '2.5.29.30',
  authorityKeyIdentifier: '2.5.29.35',
  extKeyUsage: '2.5.29.37',
} as const;

/** Object identifiers of the extended key usages a verifier of TLS clients reads (RFC 5280 §4.2.1.12). */
export const EXTENDED_KEY_USAGE_OID = {
  clientAuth: '1.3.6.1.5.5.7.3.2',
  any: '2.5.29.37.0',
} as const;

/** An AlgorithmIdentifier: its OID, and the DER of its parameters when it has any. */
export interface AlgorithmIdentifier {
  readonly oid: string;
  readonly parameters?: Uint8Array;
}

/** One extension as written: its OID, whether it is critical, and the DER of its value. */
export interface CertificateExtension {
  readonly oid: string;
  readonly critical: boolean;
  readonly value: Uint8Array;
}

/** The URI name constraints of a CA certificate (RFC 5280 §4.2.1.10). */
export interface UriNameConstraints {
  /** Permitted URI hosts: a host, or a domain written with a leading `.`. */
  readonly permitted: readonly string[];
  /** Excluded URI hosts, written as permitted ones are. */
  readonly excluded: readonly string[];
  /**
   * Whether it also constrains something this reader does not apply: a name of another type than
   * a URI, or a subtree with a minimum or maximum. A verifier that cannot apply a constraint
   * refuses the path it is on.
   */
  readonly other: boolean;
}

/** What a certificate states. Times are epoch milliseconds; names are DER, compared as bytes. */
export interface ParsedCertificate {
  /** The whole certificate, DER. */
  readonly der: Uint8Array;
  /** The TBSCertificate, DER: what the signature covers. */
  readonly tbs: Uint8Array;
  readonly signatureAlgorithm: AlgorithmIdentifier;
  /** The signature, as the signatureValue bit string holds it. */
  readonly signature: Uint8Array;
  /** The serial number's octets. */
  readonly serial: Uint8Array;
  /** The issuer's Name, DER. */
  readonly issuer: Uint8Array;
  /** The subject's Name, DER. */
  readonly subject: Uint8Array;
  readonly notBefore: number;
  readonly notAfter: number;
  /** The SubjectPublicKeyInfo, DER. */
  readonly spki: Uint8Array;
  /** The key's algorithm; for an EC key, `parameters` is the DER of its named curve's OID. */
  readonly keyAlgorithm: AlgorithmIdentifier;
  /** For an EC key, its named curve's OID. */
  readonly keyCurve?: string;
  /** The subjectPublicKey bits. */
  readonly publicKey: Uint8Array;
  readonly extensions: readonly CertificateExtension[];
  /** Basic constraints, when the extension is present. */
  readonly basicConstraints?: { readonly ca: boolean; readonly pathLen?: number };
  /** The key usage bits set, when the extension is present. */
  readonly keyUsage?: ReadonlySet<KeyUsageBit>;
  /** The extended key usage OIDs, when the extension is present. */
  readonly extKeyUsage?: readonly string[];
  /** The URIs among its subject alternative names, in order. */
  readonly uris: readonly string[];
  /** How many subject alternative names of any type it has. */
  readonly subjectAltNames: number;
  /** URI name constraints, when the extension is present. */
  readonly nameConstraints?: UriNameConstraints;
}

/** The tags of the GeneralName choices (RFC 5280 §4.2.1.6), `[0]` to `[8]`. */
const GENERAL_NAME_TAGS = [0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88];
const URI_NAME = 0x86;
const EC_PUBLIC_KEY = '1.2.840.10045.2.1';

/**
 * Read one certificate.
 *
 * @throws {DerError} when it is not DER, not a certificate, or one RFC 5280 has no CA issue.
 */
export function parseCertificate(der: Uint8Array): ParsedCertificate {
  const outer = elementsOf(readElement(der), DER_TAG.sequence);
  if (outer.length !== 3) throw new DerError('certificate-shape', 'a certificate is three elements');
  const tbsElement = elementAtIndex(outer, 0, DER_TAG.sequence);
  const algorithmElement = elementAtIndex(outer, 1);
  const signatureAlgorithm = readAlgorithm(algorithmElement);
  const signatureBits = readBitString(elementAtIndex(outer, 2));
  if (signatureBits.unused !== 0) throw new DerError('signature-bits', 'a signature is whole octets');

  const fields = elementsOf(tbsElement);
  const version = elementAtIndex(fields, 0, 0xa0);
  const versionFields = elementsOf(version);
  if (versionFields.length !== 1 || readSmallInteger(elementAtIndex(versionFields, 0)) !== 2) throw new DerError('version', 'not a version 3 certificate');
  const serial = readInteger(elementAtIndex(fields, 1));
  if ((serial[0] ?? 0) >= 0x80) throw new DerError('serial-negative', 'a negative serial number');
  if (!sameBytes(elementAtIndex(fields, 2).encoded, algorithmElement.encoded)) throw new DerError('algorithm-mismatch', 'two signature algorithms');
  const issuer = elementAtIndex(fields, 3, DER_TAG.sequence).encoded;
  const validity = elementsOf(elementAtIndex(fields, 4), DER_TAG.sequence);
  if (validity.length !== 2) throw new DerError('validity-shape', 'a validity is two times');
  const subject = elementAtIndex(fields, 5, DER_TAG.sequence).encoded;
  const spkiElement = elementAtIndex(fields, 6, DER_TAG.sequence);
  const spkiFields = elementsOf(spkiElement);
  if (spkiFields.length !== 2) throw new DerError('key-shape', 'a key is an algorithm and its bits');
  const keyAlgorithm = readAlgorithm(elementAtIndex(spkiFields, 0));
  const keyBits = readBitString(elementAtIndex(spkiFields, 1));
  if (keyBits.unused !== 0) throw new DerError('key-bits', 'a key is whole octets');
  if (fields.length > 8 || (fields.length === 8 && !isTag(fields[7], 0xa3))) throw new DerError('unique-ids', 'unique IDs, or fields past the extensions');

  const extensions = fields.length === 8 ? readExtensions(elementAtIndex(fields, 7)) : [];
  const decoded = decodeExtensions(extensions);
  return {
    der,
    tbs: tbsElement.encoded,
    signatureAlgorithm,
    signature: signatureBits.bits,
    serial,
    issuer,
    subject,
    notBefore: readTime(elementAtIndex(validity, 0)),
    notAfter: readTime(elementAtIndex(validity, 1)),
    spki: spkiElement.encoded,
    keyAlgorithm,
    ...(keyAlgorithm.oid === EC_PUBLIC_KEY && keyAlgorithm.parameters !== undefined ? { keyCurve: readOid(readElement(keyAlgorithm.parameters)) } : {}),
    publicKey: keyBits.bits,
    extensions,
    ...decoded,
  };
}

/**
 * Whether a certificate's extended key usages leave it to the authentication of a TLS client
 * (RFC 5280 §4.2.1.12): it states none, or client authentication, or any usage, is among them.
 */
export function allowsClientAuth(certificate: Pick<ParsedCertificate, 'extKeyUsage'>): boolean {
  const stated = certificate.extKeyUsage;
  return stated === undefined || stated.includes(EXTENDED_KEY_USAGE_OID.clientAuth) || stated.includes(EXTENDED_KEY_USAGE_OID.any);
}

/** Whether a certificate is self-issued: its subject and issuer are one name (RFC 5280 §6.1). */
export function isSelfIssued(certificate: ParsedCertificate): boolean {
  return sameBytes(certificate.subject, certificate.issuer);
}

function readAlgorithm(element: DerElement): AlgorithmIdentifier {
  const parts = elementsOf(element, DER_TAG.sequence);
  if (parts.length < 1 || parts.length > 2) throw new DerError('algorithm-shape', 'an algorithm is an OID and its parameters');
  const parameters = parts[1];
  return { oid: readOid(elementAtIndex(parts, 0)), ...(parameters === undefined ? {} : { parameters: parameters.encoded }) };
}

function readExtensions(field: DerElement): CertificateExtension[] {
  const inner = elementsOf(field);
  if (inner.length !== 1) throw new DerError('extensions-shape', 'extensions are one sequence');
  const list = elementsOf(elementAtIndex(inner, 0), DER_TAG.sequence);
  if (list.length === 0) throw new DerError('extensions-shape', 'an extensions field with no extension');
  const seen = new Set<string>();
  return list.map((element) => {
    const parts = elementsOf(element, DER_TAG.sequence);
    if (parts.length < 2 || parts.length > 3) throw new DerError('extension-shape', 'an extension is an OID, criticality and a value');
    const oid = readOid(elementAtIndex(parts, 0));
    if (seen.has(oid)) throw new DerError('extension-twice', `extension ${oid} twice`);
    seen.add(oid);
    const critical = parts.length === 3 && readBoolean(elementAtIndex(parts, 1));
    if (parts.length === 3 && !critical) throw new DerError('critical-false', 'critical FALSE is left out, as DER leaves a default');
    return { oid, critical, value: readOctetString(elementAtIndex(parts, parts.length - 1)) };
  });
}

type DecodedExtensions = Pick<ParsedCertificate, 'basicConstraints' | 'keyUsage' | 'extKeyUsage' | 'uris' | 'subjectAltNames' | 'nameConstraints'>;

function decodeExtensions(extensions: readonly CertificateExtension[]): DecodedExtensions {
  const decoded: { -readonly [K in keyof DecodedExtensions]: DecodedExtensions[K] } = { uris: [], subjectAltNames: 0 };
  for (const { oid, value } of extensions) {
    if (oid === EXTENSION_OID.basicConstraints) decoded.basicConstraints = readBasicConstraints(readElement(value));
    else if (oid === EXTENSION_OID.keyUsage) decoded.keyUsage = readKeyUsage(readElement(value));
    else if (oid === EXTENSION_OID.extKeyUsage) decoded.extKeyUsage = nonEmpty(elementsOf(readElement(value), DER_TAG.sequence)).map(readOid);
    else if (oid === EXTENSION_OID.subjectAltName) {
      const names = nonEmpty(elementsOf(readElement(value), DER_TAG.sequence)).map(generalName);
      decoded.subjectAltNames = names.length;
      decoded.uris = names.flatMap((name) => (name.tag === URI_NAME ? [asciiText(name.contents)] : []));
    } else if (oid === EXTENSION_OID.nameConstraints) decoded.nameConstraints = readNameConstraints(readElement(value));
  }
  return decoded;
}

function readBasicConstraints(element: DerElement): { ca: boolean; pathLen?: number } {
  const parts = elementsOf(element, DER_TAG.sequence);
  let index = 0;
  const caField = parts[index];
  // A cA FALSE written out is read as left out: it can only restrict.
  const ca = isTag(caField, DER_TAG.boolean) ? (index += 1, readBoolean(caField)) : false;
  const pathField = parts[index];
  const pathLen = isTag(pathField, DER_TAG.integer) ? (index += 1, readSmallInteger(pathField)) : undefined;
  if (index !== parts.length) throw new DerError('basic-constraints-shape', 'basic constraints hold a boolean and a path length');
  return { ca, ...(pathLen === undefined ? {} : { pathLen }) };
}

function readKeyUsage(element: DerElement): Set<KeyUsageBit> {
  const bits = readNamedBits(element);
  const set = new Set(KEY_USAGE_BITS.filter((_bit, index) => hasBit(bits, index)));
  if (!bits.bits.some((octet) => octet !== 0)) throw new DerError('key-usage-empty', 'a key usage with no bit set');
  return set;
}

function readNameConstraints(element: DerElement): UriNameConstraints {
  const parts = elementsOf(element, DER_TAG.sequence);
  const permittedField = parts.find((part) => part.tag === 0xa0);
  const excludedField = parts.find((part) => part.tag === 0xa1);
  const expected = (permittedField === undefined ? 0 : 1) + (excludedField === undefined ? 0 : 1);
  if (parts.length === 0 || parts.length !== expected || (parts.length === 2 && parts[0]?.tag !== 0xa0)) {
    throw new DerError('name-constraints-shape', 'name constraints are permitted and excluded subtrees');
  }
  let other = false;
  const subtrees = (field: DerElement | undefined): string[] =>
    field === undefined
      ? []
      : nonEmpty(elementsOf(field)).flatMap((subtree) => {
          const [base, ...bounds] = elementsOf(subtree, DER_TAG.sequence);
          if (base === undefined) throw new DerError('subtree-base', 'a subtree has a base');
          const name = generalName(base);
          if (name.tag !== URI_NAME || bounds.length > 0) {
            other = true;
            return [];
          }
          return [asciiText(name.contents)];
        });
  const permitted = subtrees(permittedField);
  const excluded = subtrees(excludedField);
  return { permitted, excluded, other };
}

function generalName(element: DerElement): DerElement {
  if (!GENERAL_NAME_TAGS.includes(element.tag)) throw new DerError('general-name', 'not a general name');
  return element;
}

function nonEmpty(elements: DerElement[]): DerElement[] {
  if (elements.length === 0) throw new DerError('empty-list', 'a list of at least one');
  return elements;
}
