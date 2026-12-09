/**
 * The X.509-SVID verifier's verdicts, held to OpenSSL's on chains drawn from a seed.
 *
 * Each draw is a chain a trust domain could issue (a root, none to two intermediates, a leaf)
 * with none to three changes made to it. A change is one of three kinds, and each is written so
 * that it decides the chain alone, whatever is changed beside it:
 *
 * - a valid one, which every verifier accepts: another key type, a path length that just fits, a
 *   name constraint the names meet, a root rotated under its own name, the chain in another order;
 * - a fault, which `verifyX509Svid` refuses: a certificate outside its validity, a signature that
 *   does not verify, a CA that may not sign or may not issue for a TLS client, a constraint broken,
 *   a leaf that is no X.509-SVID; and
 * - a known difference, which `verifyX509Svid` accepts and OpenSSL refuses, for a reason stated
 *   where it is drawn.
 *
 * Every chain goes to `verifyX509Svid` and to OpenSSL (`./helpers/x509-openssl.ts`), and the test
 * fails on:
 *
 * - a chain the verifier accepts and OpenSSL refuses, unless it carries a known difference and
 *   OpenSSL refuses it as that difference is refused;
 * - a chain with a fault that the verifier accepts; and
 * - a chain with valid changes alone that either refuses.
 *
 * OpenSSL accepting what the verifier refuses is no failure: the verifier holds a chain to
 * X509-SVID as well as to RFC 5280, and refuses what it does not apply.
 *
 * The seed and the count are fixed, so a run draws the same chains each time. To draw others:
 * `X509_DIFFERENTIAL_SEED=7 X509_DIFFERENTIAL_COUNT=5000 npx vitest run <this file>`.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { JWK } from 'jose';
import { logger } from '../../../logging/index.js';
import type { TrustBundleSource } from '../../../utils/trust-bundle.js';
import type { KeyUsageBit } from '../x509-certificate.js';
import {
  TEST_OID,
  buildTestCertificate,
  generateTestKey,
  testDer,
  testExtension,
  testName,
  type TestExtension,
  type TestKey,
  type TestX509KeyAlgorithm,
} from '../testing-x509.js';
import { openSslOracle, type OpenSslOracle, type OpenSslVerdict } from './helpers/x509-openssl.js';
import { verifyChain } from './helpers/x509.js';

const SEED = Number(process.env.X509_DIFFERENTIAL_SEED ?? 20261209);
const COUNT = Number(process.env.X509_DIFFERENTIAL_COUNT ?? 300);
const TRUST_DOMAIN = 'prod.example';
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** id-kp-emailProtection: a usage that is no TLS client's. */
const EMAIL_PROTECTION = '1.3.6.1.5.5.7.3.4';
const UNKNOWN_EXTENSION: TestExtension = { oid: '1.3.6.1.4.1.55555.1.1', critical: true, value: testDer.null() };

/** A generator of numbers from a seed (mulberry32): the same seed draws the same chains. */
function seeded(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let mixed = state;
    mixed = Math.imul(mixed ^ (mixed >>> 15), mixed | 1);
    mixed ^= mixed + Math.imul(mixed ^ (mixed >>> 7), mixed | 61);
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4_294_967_296;
  };
}

type Window = 'valid' | 'expired' | 'not-yet-valid';
type Signature = 'verifies' | 'tampered' | 'by-another-key';
type NameConstraints = { readonly permitted: readonly string[]; readonly excluded: readonly string[] } | 'dns';

/** What one certificate of a drawn chain states. */
interface CertificatePlan {
  /** The subject's common name. */
  name: string;
  keyAlgorithm: TestX509KeyAlgorithm;
  basicConstraints: 'ca' | 'not-ca' | 'absent';
  /** A CA's path length: none stated, the fewest that holds the chain below it, or one fewer. */
  pathLen: 'none' | 'fits' | 'short';
  keyUsage: readonly KeyUsageBit[] | null;
  keyUsageCritical: boolean;
  extKeyUsage: readonly string[] | null;
  uris: readonly string[];
  nameConstraints: NameConstraints | null;
  window: Window;
  unknownCriticalExtension: boolean;
  signature: Signature;
  /** What a change has stated of it already. */
  changed: Set<string>;
}

/** A change made to a drawn chain, and what it does to the verdicts. */
interface Change {
  readonly label: string;
  readonly kind: 'valid' | 'fault' | 'known-difference';
}

/** A chain as drawn: its certificates from the root down, how it is presented, and what was changed. */
interface ChainPlan {
  root: CertificatePlan;
  /** From the one the root issued down to the one that issued the leaf. */
  intermediates: CertificatePlan[];
  leaf: CertificatePlan;
  /** Whether every certificate carries subject and authority key identifiers, as a CA's do. */
  keyIdentifiers: boolean;
  presented: { shuffled: boolean; withRoot: boolean; withStranger: boolean; twice: boolean; without: number | undefined };
  bundle: { withStranger: boolean; withoutRoot: boolean };
  changes: Change[];
}

const signing = (name: string): CertificatePlan => ({
  name,
  keyAlgorithm: 'P-256',
  basicConstraints: 'ca',
  pathLen: 'none',
  keyUsage: ['keyCertSign', 'cRLSign'],
  keyUsageCritical: true,
  extKeyUsage: null,
  uris: [`spiffe://${TRUST_DOMAIN}`],
  nameConstraints: null,
  window: 'valid',
  unknownCriticalExtension: false,
  signature: 'verifies',
  changed: new Set(),
});

/** A chain a trust domain could issue, as SPIRE writes one, with nothing changed. */
function basePlan(intermediates: number): ChainPlan {
  return {
    root: signing('root'),
    intermediates: Array.from({ length: intermediates }, (_unused, index) => signing(`intermediate ${index + 1}`)),
    leaf: {
      ...signing('workload'),
      basicConstraints: 'not-ca',
      keyUsage: ['digitalSignature', 'keyEncipherment', 'keyAgreement'],
      extKeyUsage: [TEST_OID.serverAuth, TEST_OID.clientAuth],
      uris: [`spiffe://${TRUST_DOMAIN}/ns/agents/sa/planner`],
    },
    keyIdentifiers: true,
    presented: { shuffled: false, withRoot: false, withStranger: false, twice: false, without: undefined },
    bundle: { withStranger: false, withoutRoot: false },
    changes: [],
  };
}

type Random = () => number;
const pick = <T>(random: Random, from: readonly T[]): T => from[Math.floor(random() * from.length)] as T;
/** The CAs of a plan, the root first. */
const cas = (plan: ChainPlan): CertificatePlan[] => [plan.root, ...plan.intermediates];
const intermediatesOf = (plan: ChainPlan): CertificatePlan[] => plan.intermediates;
const leafOf = (plan: ChainPlan): CertificatePlan[] => [plan.leaf];
const rootOf = (plan: ChainPlan): CertificatePlan[] => [plan.root];
/** The certificates another one issued, whose signatures a path checks: a trust anchor's own is checked by no verifier. */
const issuedOf = (plan: ChainPlan): CertificatePlan[] => [...plan.intermediates, plan.leaf];
const everyOf = (plan: ChainPlan): CertificatePlan[] => [...cas(plan), plan.leaf];
/** Whether a CA of the plan is a root rotated under its own name: its name is the one above it. */
const rotated = (plan: ChainPlan): boolean => cas(plan).some((ca, index, all) => index > 0 && ca.name === all[index - 1]?.name);
/** The CAs with a CA below them that is counted against a path length: one not rotated under its issuer's name. */
const withCountedBelow = (plan: ChainPlan): CertificatePlan[] => cas(plan).filter((_ca, index, all) => all.slice(index + 1).some((below, at) => below.name !== all[index + at]?.name));
/** How a certificate is told apart in a label. */
const where = (plan: ChainPlan, certificate: CertificatePlan): string =>
  certificate === plan.root ? 'the root' : certificate === plan.leaf ? 'the leaf' : `intermediate ${plan.intermediates.indexOf(certificate) + 1} of ${plan.intermediates.length}`;

/**
 * A way to change a chain. `applies` says whether the plan can take it and keep what its kind
 * says; `apply` makes the change and answers what it did.
 */
interface Mutation {
  readonly kind: Change['kind'];
  applies?(plan: ChainPlan): boolean;
  apply(plan: ChainPlan, random: Random): string;
}

type Field = Exclude<keyof CertificatePlan, 'name' | 'changed'>;

/**
 * A change that states one thing of one certificate, drawn among those of `among` that no earlier
 * change stated it of: a later change never writes over an earlier one, so each decides the chain
 * as its kind says.
 */
function stating<F extends Field>(kind: Change['kind'], among: (plan: ChainPlan) => CertificatePlan[], field: F, value: CertificatePlan[F], what: string): Mutation {
  const open = (plan: ChainPlan): CertificatePlan[] => among(plan).filter((certificate) => !certificate.changed.has(field));
  return {
    kind,
    applies: (plan) => open(plan).length > 0,
    apply: (plan, random) => {
      const certificate = pick(random, open(plan));
      certificate[field] = value;
      certificate.changed.add(field);
      return `${where(plan, certificate)} ${what}`;
    },
  };
}

/** A change to the chain's shape, to how it is presented or to what the bundle holds. */
const shaping = (kind: Change['kind'], applies: (plan: ChainPlan) => boolean, apply: (plan: ChainPlan, random: Random) => string): Mutation => ({ kind, applies, apply });

const MUTATIONS: readonly Mutation[] = [
  // Valid: every verifier accepts the chain still.
  stating('valid', cas, 'keyAlgorithm', 'P-384', 'has a P-384 key'),
  stating('valid', cas, 'keyAlgorithm', 'P-521', 'has a P-521 key'),
  stating('valid', cas, 'keyAlgorithm', 'RSA', 'has an RSA key'),
  stating('valid', cas, 'keyAlgorithm', 'Ed25519', 'has an Ed25519 key'),
  stating('valid', cas, 'pathLen', 'fits', 'states the path length that just fits'),
  stating('valid', cas, 'nameConstraints', { permitted: [TRUST_DOMAIN], excluded: [] }, 'permits URIs of the trust domain alone'),
  stating('valid', cas, 'nameConstraints', { permitted: ['.example'], excluded: [] }, 'permits URIs of hosts under .example'),
  stating('valid', cas, 'nameConstraints', { permitted: [], excluded: ['partner.example', `.${TRUST_DOMAIN}`] }, "excludes URIs of another host and of the trust domain's subdomains"),
  stating('valid', cas, 'extKeyUsage', [TEST_OID.serverAuth, TEST_OID.clientAuth], 'states extended key usages with client authentication among them'),
  stating('valid', cas, 'uris', [], 'carries no URI, as an upstream CA'),
  stating('valid', intermediatesOf, 'uris', [`https://${TRUST_DOMAIN}/ca`], 'carries a URI that is no SPIFFE ID'),
  // A CA with a SPIFFE ID marks its key usage critical (X509-SVID §4.3), so a root that states no key usage carries none.
  shaping(
    'valid',
    (plan) => !plan.root.changed.has('keyUsage') && !plan.root.changed.has('uris'),
    (plan) => {
      plan.root.keyUsage = null;
      plan.root.uris = [];
      plan.root.changed.add('keyUsage').add('uris');
      return 'the root states no key usage, and carries no URI';
    },
  ),
  stating('valid', rootOf, 'uris', ['spiffe://upstream.example'], "carries another trust domain's SPIFFE ID, as a bundle's owner may hold one"),
  // OpenSSL tells two issuers of one name apart by their key identifiers alone, so a rotation is drawn only with them.
  shaping(
    'valid',
    (plan) => plan.keyIdentifiers && !rotated(plan) && plan.intermediates.length < 3,
    (plan, random) => {
      const at = Math.floor(random() * (plan.intermediates.length + 1));
      const above = cas(plan)[at] as CertificatePlan;
      const told = where(plan, above);
      plan.intermediates.splice(at, 0, signing(above.name));
      return `${told} is rotated: a CA of its name and a new key stands below it`;
    },
  ),
  shaping(
    'valid',
    (plan) => plan.keyIdentifiers && !rotated(plan),
    (plan) => ((plan.keyIdentifiers = false), 'no certificate carries key identifiers'),
  ),
  stating('valid', leafOf, 'extKeyUsage', null, 'states no extended key usage'),
  stating('valid', leafOf, 'extKeyUsage', [TEST_OID.clientAuth], 'states client authentication alone'),
  stating('valid', leafOf, 'keyUsage', ['digitalSignature'], 'states digitalSignature alone'),
  stating('valid', leafOf, 'keyAlgorithm', 'P-384', 'has a P-384 key'),
  stating('valid', leafOf, 'keyAlgorithm', 'Ed25519', 'has an Ed25519 key'),
  shaping(
    'valid',
    (plan) => plan.intermediates.length > 1 && !plan.presented.shuffled,
    (plan) => ((plan.presented.shuffled = true), 'the intermediates are presented in another order'),
  ),
  shaping(
    'valid',
    (plan) => !plan.presented.withRoot,
    (plan) => ((plan.presented.withRoot = true), 'the root is presented with the chain'),
  ),
  shaping(
    'valid',
    (plan) => !plan.presented.withStranger,
    (plan) => ((plan.presented.withStranger = true), 'a CA of another name is presented with the chain'),
  ),
  shaping(
    'valid',
    (plan) => plan.intermediates.length > 0 && !plan.presented.twice,
    (plan) => ((plan.presented.twice = true), 'an intermediate is presented twice'),
  ),
  shaping(
    'valid',
    (plan) => !plan.bundle.withStranger,
    (plan) => ((plan.bundle.withStranger = true), 'the bundle holds another root beside the one that issued'),
  ),

  // Faults: verifyX509Svid refuses the chain.
  stating('fault', everyOf, 'window', 'expired', 'has expired'),
  stating('fault', everyOf, 'window', 'not-yet-valid', 'is not yet valid'),
  stating('fault', issuedOf, 'signature', 'tampered', 'has a signature that does not verify'),
  stating('fault', issuedOf, 'signature', 'by-another-key', "is signed by a key that is not its issuer's"),
  stating('fault', everyOf, 'unknownCriticalExtension', true, 'has a critical extension no verifier knows'),
  stating('fault', cas, 'basicConstraints', 'not-ca', 'is no CA'),
  stating('fault', cas, 'basicConstraints', 'absent', 'states no basic constraints'),
  stating('fault', cas, 'keyUsage', ['digitalSignature', 'cRLSign'], 'states a key usage without keyCertSign'),
  stating('fault', intermediatesOf, 'keyUsage', null, 'states no key usage'),
  stating('fault', withCountedBelow, 'pathLen', 'short', 'states a path length one short of the chain below it'),
  stating('fault', cas, 'nameConstraints', { permitted: ['partner.example'], excluded: [] }, 'permits URIs of another host alone'),
  stating('fault', cas, 'nameConstraints', { permitted: [`.${TRUST_DOMAIN}`], excluded: [] }, "permits URIs of the trust domain's subdomains alone"),
  stating('fault', cas, 'nameConstraints', { permitted: [], excluded: [TRUST_DOMAIN] }, 'excludes URIs of the trust domain'),
  stating('fault', cas, 'nameConstraints', { permitted: [], excluded: ['.example'] }, 'excludes URIs of hosts under .example'),
  stating('fault', cas, 'nameConstraints', 'dns', 'constrains DNS names, which the verifier does not apply'),
  stating('fault', cas, 'extKeyUsage', [TEST_OID.serverAuth], 'states extended key usages for servers alone'),
  stating('fault', cas, 'extKeyUsage', [EMAIL_PROTECTION], 'states extended key usages for email alone'),
  stating('fault', intermediatesOf, 'uris', ['spiffe://partner.example'], "carries another trust domain's SPIFFE ID"),
  stating('fault', cas, 'uris', [`spiffe://${TRUST_DOMAIN}/ca`], 'carries a SPIFFE ID with a path'),
  stating('fault', leafOf, 'extKeyUsage', [TEST_OID.serverAuth], 'states extended key usages for servers alone'),
  stating('fault', leafOf, 'basicConstraints', 'ca', 'is a CA'),
  stating('fault', leafOf, 'basicConstraints', 'absent', 'states no basic constraints'),
  stating('fault', leafOf, 'keyUsage', ['keyEncipherment', 'keyAgreement'], 'states a key usage without digitalSignature'),
  stating('fault', leafOf, 'keyUsage', ['digitalSignature', 'keyCertSign'], 'states a key usage with keyCertSign'),
  stating('fault', leafOf, 'keyUsageCritical', false, 'states a key usage that is not critical'),
  stating('fault', leafOf, 'uris', [`spiffe://${TRUST_DOMAIN}/ns/agents/sa/planner`, `https://${TRUST_DOMAIN}/workload`], 'carries two URIs'),
  stating('fault', leafOf, 'uris', [], 'carries no URI'),
  shaping(
    'fault',
    (plan) => plan.intermediates.length > 0 && plan.presented.without === undefined,
    (plan, random) => {
      plan.presented.without = Math.floor(random() * plan.intermediates.length);
      return `intermediate ${plan.presented.without + 1} of ${plan.intermediates.length} is not presented`;
    },
  ),
  shaping(
    'fault',
    (plan) => !plan.bundle.withoutRoot,
    (plan) => ((plan.bundle.withoutRoot = true), 'the bundle does not hold the root that issued'),
  ),

  // Known differences: verifyX509Svid accepts the chain, and OpenSSL refuses it as INVALID_PURPOSE.
  // RFC 5280 §4.2.1.12 has anyExtendedKeyUsage stand for every usage, and the verifier reads it so,
  // on a leaf and on a CA. OpenSSL takes a certificate that states extended key usages for a TLS
  // client only when id-kp-clientAuth itself is among them.
  stating('known-difference', everyOf, 'extKeyUsage', [TEST_OID.anyExtendedKeyUsage], 'states anyExtendedKeyUsage alone'),
];

/** Draw a chain: a base of none to two intermediates, and none to three changes it can take. */
function drawPlan(random: Random): ChainPlan {
  const plan = basePlan(Math.floor(random() * 3));
  const changes = pick(random, [0, 0, 1, 1, 1, 1, 1, 2, 2, 2, 3]);
  for (let made = 0; made < changes; made += 1) {
    const mutation = pick(random, MUTATIONS);
    if (mutation.applies !== undefined && !mutation.applies(plan)) continue;
    plan.changes.push({ label: mutation.apply(plan, random), kind: mutation.kind });
  }
  return plan;
}

/** Keys made once and drawn for a chain's CAs, each used at most once in a chain. */
class KeyPool {
  private readonly made = new Map<TestX509KeyAlgorithm, TestKey[]>();
  private taken = new Map<TestX509KeyAlgorithm, number>();

  /** Start a new chain: every key is free again. */
  reset(): void {
    this.taken = new Map();
  }

  async take(algorithm: TestX509KeyAlgorithm): Promise<TestKey> {
    const keys = this.made.get(algorithm) ?? [];
    this.made.set(algorithm, keys);
    const index = this.taken.get(algorithm) ?? 0;
    this.taken.set(algorithm, index + 1);
    keys[index] ??= await generateTestKey(algorithm);
    return keys[index] as TestKey;
  }
}

/** A drawn chain as bytes: what the client presents, its leaf's key, and the trust anchors. */
interface BuiltChain {
  chain: Uint8Array[];
  privateKey: CryptoKey;
  anchors: Uint8Array[];
}

const WINDOWS: Record<Window, readonly [number, number]> = { valid: [-HOUR, HOUR], expired: [-3 * DAY, -2 * DAY], 'not-yet-valid': [2 * DAY, 3 * DAY] };

async function build(plan: ChainPlan, keys: KeyPool, now: number): Promise<BuiltChain> {
  keys.reset();
  const certificate = async (stated: CertificatePlan, key: TestKey, issuer: { name: string; key: TestKey } | undefined, countedBelow: number): Promise<Uint8Array> => {
    const signer = stated.signature === 'by-another-key' ? await keys.take('P-256') : (issuer?.key ?? key);
    const constraints = stated.nameConstraints;
    const dnsConstraint: TestExtension = {
      oid: TEST_OID.nameConstraints,
      critical: true,
      value: testDer.sequence(testDer.context(0, true, testDer.sequence(testDer.context(2, false, new TextEncoder().encode(TRUST_DOMAIN))))),
    };
    const keyUsage = stated.keyUsage === null ? undefined : testExtension.keyUsage(stated.keyUsage);
    const [from, to] = WINDOWS[stated.window];
    const pathLen = stated.pathLen === 'none' ? undefined : stated.pathLen === 'fits' ? countedBelow : countedBelow - 1;
    const der = await buildTestCertificate(
      {
        issuer: testName(issuer?.name ?? stated.name),
        subject: testName(stated.name),
        notBefore: now + from,
        notAfter: now + to,
        spki: key.spki,
        extensions: [
          ...(stated.basicConstraints === 'absent' ? [] : [testExtension.basicConstraints(stated.basicConstraints === 'ca', stated.basicConstraints === 'ca' ? pathLen : undefined)]),
          ...(keyUsage === undefined ? [] : [stated.keyUsageCritical ? keyUsage : { oid: keyUsage.oid, value: keyUsage.value }]),
          ...(stated.extKeyUsage === null ? [] : [testExtension.extKeyUsage(stated.extKeyUsage)]),
          ...(stated.uris.length === 0 ? [] : [testExtension.subjectAltName(stated.uris)]),
          ...(constraints === null ? [] : [constraints === 'dns' ? dnsConstraint : testExtension.nameConstraints(constraints.permitted, constraints.excluded)]),
          ...(stated.unknownCriticalExtension ? [UNKNOWN_EXTENSION] : []),
          ...(plan.keyIdentifiers ? await testExtension.keyIdentifiers(key.spki, (issuer?.key ?? key).spki) : []),
        ],
      },
      signer,
    );
    // The last octet of a certificate is the last of its signature.
    if (stated.signature === 'tampered') der[der.length - 1] = (der[der.length - 1] as number) ^ 0x01;
    return der;
  };

  const authorities = cas(plan);
  const authorityKeys = await Promise.all(authorities.map((ca) => keys.take(ca.keyAlgorithm)));
  /** How many CAs below the one at `index` count against its path length: each but one rotated under its issuer's name. */
  const countedBelow = (index: number): number => authorities.slice(index + 1).filter((below, at) => below.name !== authorities[index + at]?.name).length;
  const ders: Uint8Array[] = [];
  for (const [index, ca] of authorities.entries()) {
    const above = index === 0 ? undefined : { name: (authorities[index - 1] as CertificatePlan).name, key: authorityKeys[index - 1] as TestKey };
    ders.push(await certificate(ca, authorityKeys[index] as TestKey, above, countedBelow(index)));
  }
  const leafKey = await generateTestKey(plan.leaf.keyAlgorithm);
  const issuing = { name: (authorities[authorities.length - 1] as CertificatePlan).name, key: authorityKeys[authorityKeys.length - 1] as TestKey };
  const leaf = await certificate(plan.leaf, leafKey, issuing, 0);

  const stranger = async (): Promise<Uint8Array> => certificate(signing('a stranger'), await keys.take('P-256'), undefined, 0);
  const [root, ...intermediates] = ders as [Uint8Array, ...Uint8Array[]];
  let presented = intermediates.filter((_der, index) => index !== plan.presented.without).reverse();
  if (plan.presented.shuffled) presented = [...presented.slice(1), ...presented.slice(0, 1)];
  if (plan.presented.twice && presented[0] !== undefined) presented.push(presented[0]);
  if (plan.presented.withStranger) presented.push(await stranger());
  if (plan.presented.withRoot) presented.push(root);
  return {
    chain: [leaf, ...presented],
    privateKey: leafKey.privateKey,
    anchors: [...(plan.bundle.withoutRoot ? [] : [root]), ...(plan.bundle.withStranger || plan.bundle.withoutRoot ? [await stranger()] : [])],
  };
}

const bundleOf =
  (anchors: readonly Uint8Array[]): TrustBundleSource =>
  (trustDomain) =>
    trustDomain === TRUST_DOMAIN ? anchors.map((der): JWK => ({ use: 'x509-svid', x5c: [Buffer.from(der).toString('base64')] })) : undefined;

describe(`the X.509-SVID verifier against OpenSSL ${process.versions.openssl}, on ${COUNT} chains drawn from seed ${SEED}`, () => {
  let oracle: OpenSslOracle;
  beforeAll(async () => {
    oracle = await openSslOracle();
  });
  afterAll(async () => {
    vi.restoreAllMocks();
    await oracle.close();
  });

  it('accepts no chain OpenSSL refuses but for a known difference, refuses every fault, and accepts every valid chain', async () => {
    // The operator's log is told of each refusal; this reads verdicts alone.
    vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const random = seeded(SEED);
    const keys = new KeyPool();
    const failures: string[] = [];
    const tally = { valid: 0, fault: 0, 'known-difference': 0, bothAccept: 0, bothRefuse: 0, onlyOpenSslAccepts: 0, onlyVerifierAccepts: 0 };

    for (let draw = 0; draw < COUNT; draw += 1) {
      const plan = drawPlan(random);
      const built = await build(plan, keys, Date.now());
      const verifier = await verifyChain(built.chain, { bundles: bundleOf(built.anchors), clockToleranceSec: 0 });
      const openssl: OpenSslVerdict = await oracle.verdict(built);

      const kind = plan.changes.some((change) => change.kind === 'fault') ? 'fault' : plan.changes.some((change) => change.kind === 'known-difference') ? 'known-difference' : 'valid';
      tally[kind] += 1;
      tally[verifier.ok ? (openssl.accepted ? 'bothAccept' : 'onlyVerifierAccepts') : openssl.accepted ? 'onlyOpenSslAccepts' : 'bothRefuse'] += 1;
      const said = `the verifier ${verifier.ok ? 'accepts' : `refuses as ${verifier.reason}`}, OpenSSL ${openssl.accepted ? 'accepts' : `refuses as ${openssl.error}`}`;
      const drawn = `draw ${draw} of seed ${SEED} (${plan.intermediates.length} intermediates; ${plan.changes.map((change) => change.label).join('; ') || 'nothing changed'})`;
      const fail = (why: string): void => void failures.push(`${why}: ${said}, on ${drawn}`);

      if (!openssl.accepted && /^(NO_CERTIFICATE_PRESENTED|CLIENT:|HANDSHAKE:)/.test(openssl.error)) fail('OpenSSL was not asked about the chain');
      else if (kind === 'valid' && !(verifier.ok && openssl.accepted)) fail('a chain with valid changes alone is refused');
      else if (kind === 'fault' && verifier.ok) fail('the verifier accepts a chain with a fault');
      else if (kind === 'known-difference' && !(verifier.ok && !openssl.accepted && openssl.error === 'INVALID_PURPOSE')) fail('a known difference is not read as it is stated');
      else if (verifier.ok && !openssl.accepted && kind !== 'known-difference') fail('the verifier accepts a chain OpenSSL refuses');
    }

    expect(failures).toEqual([]);
    // Each kind of chain is drawn, and OpenSSL refuses a fair share of the faults: a run that compares nothing fails.
    expect(tally.valid).toBeGreaterThan(COUNT * 0.2);
    expect(tally.fault).toBeGreaterThan(COUNT * 0.3);
    expect(tally['known-difference']).toBeGreaterThan(0);
    expect(tally.bothAccept).toBe(tally.valid);
    expect(tally.onlyVerifierAccepts).toBe(tally['known-difference']);
    expect(tally.bothRefuse).toBeGreaterThan(tally.fault * 0.5);
    expect(tally.bothRefuse + tally.onlyOpenSslAccepts).toBe(tally.fault);
  }, 120_000);
});
