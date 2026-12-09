/**
 * The rule a certificate breaks, as the reader names it (`../der.ts`), for the shapes RFC 5280 has a
 * certificate in. The operator's log paces a malformed chain by that rule, so a certificate refused
 * under another rule is told and counted under another key, and one that breaks a rule unseen is
 * read. Each certificate here is written by hand, field by field, and breaks one rule; none is
 * signed, as the reader reads no signature.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { DerError, type DerRule } from '../der.js';
import { TEST_OID, generateTestKey, signatureAlgorithmOf, testDer, testExtension, testName, type TestExtension } from '../testing-x509.js';
import { parseCertificate } from '../x509-certificate.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');
const EC_PUBLIC_KEY = '1.2.840.10045.2.1';
const P256 = '1.2.840.10045.3.1.7';
const COMMON_NAME = '2.5.4.3';

let algorithm: Uint8Array;
beforeAll(async () => {
  algorithm = signatureAlgorithmOf(await generateTestKey('P-256'));
});

/** An extension as a CA writes one. */
const extension = ({ oid, critical, value }: TestExtension): Uint8Array =>
  testDer.sequence(testDer.oid(oid), ...(critical === undefined ? [] : [testDer.boolean(critical)]), testDer.octetString(value));

/** A P-256 key's SubjectPublicKeyInfo, of its algorithm, its bits with `unused` bits unused, each 0 as DER has them, and any `more` fields. */
const spki = (unused = 0, ...more: Uint8Array[]): Uint8Array =>
  testDer.sequence(testDer.sequence(testDer.oid(EC_PUBLIC_KEY), testDer.oid(P256)), testDer.bitString(Uint8Array.of(4, ...new Array<number>(64).fill(6)), unused), ...more);

/** The fields a certificate is written with, each as a CA writes it unless given. */
interface Fields {
  readonly algorithm?: Uint8Array;
  readonly validity?: Uint8Array;
  readonly subject?: Uint8Array;
  readonly spki?: Uint8Array;
  readonly extensions?: Uint8Array;
  readonly after?: readonly Uint8Array[];
}

/** A certificate of `fields`, its extensions basic constraints alone unless given, and `after` written after its signature. */
function certificate(fields: Fields = {}): Uint8Array {
  const signedWith = fields.algorithm ?? algorithm;
  const tbs = testDer.sequence(
    testDer.context(0, true, testDer.integer(2)),
    testDer.integer(1),
    signedWith,
    testName('ca'),
    fields.validity ?? testDer.sequence(testDer.time(T0), testDer.time(T0 + 3_600_000)),
    fields.subject ?? testName('leaf'),
    fields.spki ?? spki(),
    fields.extensions ?? testDer.context(3, true, testDer.sequence(extension(testExtension.basicConstraints(false)))),
  );
  return testDer.sequence(tbs, signedWith, testDer.bitString(Uint8Array.of(1, 2, 3)), ...(fields.after ?? []));
}

/** Extensions of `values`, each an extension as a CA writes one. */
const extensionsOf = (...values: TestExtension[]): Uint8Array => testDer.context(3, true, testDer.sequence(...values.map(extension)));

/** The rule `der` breaks, as the reader names it; or what it threw, when that is no DerError. */
function ruleOf(der: Uint8Array): DerRule | string {
  try {
    parseCertificate(der);
  } catch (error) {
    return error instanceof DerError ? error.rule : String(error);
  }
  return 'read';
}

describe('a certificate of the shape RFC 5280 has one in', () => {
  it('is read, as each certificate below is but for the one rule it breaks', () => {
    expect(ruleOf(certificate())).toBe('read');
    expect(parseCertificate(certificate({ extensions: extensionsOf(testExtension.basicConstraints(false), testExtension.keyUsage(['encipherOnly'])) })).keyUsage).toEqual(
      new Set(['encipherOnly']),
    );
  });

  it.each<[string, DerRule, () => Fields]>([
    ['an element after its signature', 'certificate-shape', () => ({ after: [testDer.null()] })],
    ['a signature algorithm with no OID', 'algorithm-shape', () => ({ algorithm: testDer.sequence() })],
    ['a validity of three times', 'validity-shape', () => ({ validity: testDer.sequence(testDer.time(T0), testDer.time(T0 + 1000), testDer.time(T0 + 2000)) })],
    ['a validity whose start is no time', 'unexpected-tag', () => ({ validity: testDer.sequence(testDer.integer(1), testDer.time(T0)) })],
    ['a key of three fields', 'key-shape', () => ({ spki: spki(0, testDer.null()) })],
    ['a key whose bits are not whole octets', 'key-bits', () => ({ spki: spki(1) })],
    [
      'extensions of two lists',
      'extensions-shape',
      () => ({ extensions: testDer.context(3, true, testDer.sequence(extension(testExtension.basicConstraints(false))), testDer.sequence(extension(testExtension.keyUsage(['digitalSignature'])))) }),
    ],
    [
      'basic constraints with a field past the path length',
      'basic-constraints-shape',
      () => ({ extensions: extensionsOf({ oid: TEST_OID.basicConstraints, critical: true, value: testDer.sequence(testDer.boolean(true), testDer.integer(1), testDer.null()) }) }),
    ],
    [
      'a permitted subtree with no base',
      'subtree-base',
      () => ({ extensions: extensionsOf(testExtension.basicConstraints(true), { oid: TEST_OID.nameConstraints, critical: true, value: testDer.sequence(testDer.element(0xa0, testDer.sequence())) }) }),
    ],
    [
      'a subject whose name holds a tag in the high form',
      'tag-form',
      () => ({ subject: testDer.sequence(testDer.set(testDer.sequence(testDer.oid(COMMON_NAME), Uint8Array.of(0x1f, 0x01, 0x00)))) }),
    ],
  ])('with %s is refused as %s', (_name, rule, fields) => {
    expect(ruleOf(certificate(fields()))).toBe(rule);
  });
});
