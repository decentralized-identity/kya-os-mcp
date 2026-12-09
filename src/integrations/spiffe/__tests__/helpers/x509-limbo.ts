/**
 * x509-limbo (https://github.com/C2SP/x509-limbo), the shared X.509 path validation test suite,
 * read against the X.509-SVID verifier's own certificate reader and path search
 * (`../../x509-certificate.ts`, `../../x509-path.ts`), as `verifyX509Svid` runs them.
 *
 * A limbo case is a WebPKI chain: its leaf carries no SPIFFE ID, so `verifyX509Svid` would refuse
 * every one at the leaf, before the code the suite tests. A case is read here as the verifier reads
 * a chain once its leaf has named a trust domain: the leaf and the presented intermediates are
 * parsed, and one that does not parse refuses the chain; the trusted certificates are parsed as a
 * bundle's entries are, and one that does not parse, or is no CA that may sign, is passed over; the
 * leaf's key is held to the keys the verifier takes; and a path is searched for at the case's time.
 * What X509-SVID asks of a leaf alone (its one URI name, its key usage) is not asked: limbo's
 * leaves are not SVIDs, and `x509-svid.test.ts` holds the verifier to those rules.
 *
 * The suite expects a relying party to match the peer's name as well, which the verifier does not:
 * an X.509-SVID names its workload by its URI, and the verifier answers with it. So a case is also
 * read for whether its leaf could carry the expected name at all ({@link mayCarryPeerName}), by a
 * reading broader than any relying party's, and a chain the suite refuses that could not carry it
 * says nothing of the path.
 *
 * Each case then stands one of four ways ({@link limboStanding}): the reading agrees with the
 * suite; it accepts what the suite refuses, for a reason that puts the case out of the verifier's
 * scope; it refuses what the suite accepts, for a rule that makes the verifier stricter; or
 * nothing explains the difference, which fails `../x509-limbo.suite.ts`.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { DerError, elementsOf, readElement, sameBytes } from '../../der.js';
import { EXTENSION_OID, allowsClientAuth, parseCertificate, type ParsedCertificate } from '../../x509-certificate.js';
import { findPath, isSigning, type PathFailure, type Unreached } from '../../x509-path.js';
import { isAcceptedKey } from '../../x509-signature.js';
import { ACCEPTED_OUT_OF_SCOPE, REFUSED_STRICTER, UNOFFERED_FEATURES, type LimboExplanation } from './x509-limbo-scope.js';

/** A peer name a limbo case expects the leaf to carry. */
export interface LimboPeerName {
  readonly kind: string;
  readonly value: string;
}

/** One x509-limbo testcase, as `limbo.json` holds it: the members this harness reads. */
export interface LimboCase {
  readonly id: string;
  readonly features: readonly string[];
  readonly trusted_certs: readonly string[];
  readonly untrusted_intermediates: readonly string[];
  readonly peer_certificate: string;
  /** When the chain is checked, as RFC 3339, or `null` for now. */
  readonly validation_time: string | null;
  readonly expected_result: 'SUCCESS' | 'FAILURE';
  readonly expected_peer_name: LimboPeerName | null;
}

/** A limbo suite file. */
export interface LimboSuite {
  readonly version: number;
  readonly testcases: readonly LimboCase[];
}

/** The suite this harness is written against: where it is published, and what its bytes are. */
export interface LimboPin {
  readonly repository: string;
  readonly commit: string;
  readonly file: string;
  readonly sha256: string;
  readonly bytes: number;
}

/** The pin, as `../x509-limbo.pin.json` states it. `scripts/fetch-x509-limbo.mjs` fetches the suite it names. */
export const LIMBO_PIN = JSON.parse(readFileSync(new URL('../x509-limbo.pin.json', import.meta.url), 'utf8')) as LimboPin;

/** Where `scripts/fetch-x509-limbo.mjs` keeps the pinned suite: outside the tree git tracks, by its commit. */
export const LIMBO_SUITE_PATH = fileURLToPath(new URL(`../../../../../node_modules/.cache/x509-limbo/${LIMBO_PIN.commit}/${LIMBO_PIN.file}`, import.meta.url));

/**
 * The pinned suite, read from {@link LIMBO_SUITE_PATH} and held to the pin's SHA-256 before a byte
 * of it is parsed.
 *
 * @throws {Error} when the file is not there, or is not the pinned bytes.
 */
export function loadPinnedLimboSuite(path: string = LIMBO_SUITE_PATH, pin: LimboPin = LIMBO_PIN): LimboSuite {
  let bytes: Buffer;
  try {
    bytes = readFileSync(path);
  } catch {
    throw new Error(`x509-limbo is not at ${path}: fetch it with \`node scripts/fetch-x509-limbo.mjs\` (\`npm run test:x509-limbo\` does both)`);
  }
  const digest = createHash('sha256').update(bytes).digest('hex');
  if (digest !== pin.sha256) throw new Error(`${path} is not x509-limbo at ${pin.commit}: its SHA-256 is ${digest}, and the pin's is ${pin.sha256}`);
  return JSON.parse(bytes.toString('utf8')) as LimboSuite;
}

/** Why the verifier's reading refuses a limbo chain. */
export type LimboRefusal = 'malformed' | 'leaf-key' | 'no-anchor' | PathFailure | Unreached;

/** What the verifier's reading makes of a limbo chain: a path that holds, or why none does. */
export type LimboVerdict = { readonly accepted: true; readonly pathLength: number } | { readonly accepted: false; readonly why: LimboRefusal; readonly detail?: string };

const PEM = /-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----/;

/** The DER a PEM certificate holds. */
export function certificateDer(pem: string): Uint8Array {
  const body = PEM.exec(pem)?.[1];
  if (body === undefined) throw new TypeError('not a PEM certificate');
  return Uint8Array.from(Buffer.from(body.replace(/\s+/g, ''), 'base64'));
}

/** The instant a case is checked at, in epoch milliseconds: its `validation_time`, or `now` when it names none. */
export function validationTime(testcase: Pick<LimboCase, 'validation_time'>, now: number): number {
  if (testcase.validation_time === null) return now;
  const at = Date.parse(testcase.validation_time);
  if (Number.isNaN(at)) throw new TypeError(`validation_time ${testcase.validation_time} is no instant`);
  return at;
}

/**
 * What the verifier's reading makes of `testcase`'s chain at `nowMs`, with no clock skew allowed:
 * the suite's times are exact. The trust domain is one no limbo certificate names, so no
 * certificate's SPIFFE ID decides a path.
 */
export async function limboVerdict(testcase: LimboCase, nowMs: number): Promise<LimboVerdict> {
  const presented: ParsedCertificate[] = [];
  for (const pem of [testcase.peer_certificate, ...testcase.untrusted_intermediates]) {
    try {
      presented.push(parseCertificate(certificateDer(pem)));
    } catch (error) {
      return { accepted: false, why: 'malformed', detail: error instanceof DerError ? error.rule : String(error) };
    }
  }
  const [leaf, ...rest] = presented as [ParsedCertificate, ...ParsedCertificate[]];
  if (!(await isAcceptedKey(leaf))) return { accepted: false, why: 'leaf-key' };
  const anchors: ParsedCertificate[] = [];
  for (const pem of testcase.trusted_certs) {
    try {
      const anchor = parseCertificate(certificateDer(pem));
      if (isSigning(anchor, true)) anchors.push(anchor);
    } catch {
      // A bundle entry that does not parse is passed over, as `../../x509-anchors.ts` passes it over.
    }
  }
  if (anchors.length === 0) return { accepted: false, why: 'no-anchor' };
  // As `verifyX509Svid` takes them: a presented trust anchor is the anchor, and one presented twice is one intermediate.
  const intermediates = rest.filter(
    (certificate, index) => !anchors.some((anchor) => sameBytes(anchor.der, certificate.der)) && rest.findIndex((other) => sameBytes(other.der, certificate.der)) === index,
  );
  const found = await findPath(leaf, { trustDomain: 'x509-limbo.invalid', anchors, intermediates, nowMs, toleranceMs: 0 });
  if ('path' in found) return { accepted: true, pathLength: found.path.length };
  return { accepted: false, why: 'failure' in found ? found.failure : found.unreached };
}

const DNS_NAME = 0x82;
const IP_ADDRESS = 0x87;

/** The DNS names and IP addresses among a certificate's subject alternative names; none when it has no such extension or it does not read. */
function alternativeNames(certificate: ParsedCertificate): { readonly dns: string[]; readonly ips: Uint8Array[] } {
  const names = { dns: [] as string[], ips: [] as Uint8Array[] };
  const extension = certificate.extensions.find(({ oid }) => oid === EXTENSION_OID.subjectAltName);
  if (extension === undefined) return names;
  try {
    for (const name of elementsOf(readElement(extension.value))) {
      if (name.tag === DNS_NAME) names.dns.push(Buffer.from(name.contents).toString('latin1'));
      if (name.tag === IP_ADDRESS) names.ips.push(name.contents);
    }
  } catch {
    // Names that do not read are no names.
  }
  return names;
}

/** An IP address as text, in the octets a certificate writes it in; `undefined` when it is none this reads. */
function ipOctets(text: string): Uint8Array | undefined {
  const four = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (four !== null) {
    const octets = four.slice(1).map(Number);
    return octets.every((octet) => octet <= 255) ? Uint8Array.from(octets) : undefined;
  }
  if (!text.includes(':')) return undefined;
  const [head = '', tail] = text.split('::') as [string, string | undefined];
  const groups = (part: string): number[] => (part === '' ? [] : part.split(':').map((group) => Number.parseInt(group, 16)));
  const before = groups(head);
  const after = tail === undefined ? [] : groups(tail);
  const filled = tail === undefined ? before : [...before, ...new Array<number>(Math.max(0, 8 - before.length - after.length)).fill(0), ...after];
  if (filled.length !== 8 || filled.some((group) => !Number.isInteger(group) || group < 0 || group > 0xffff)) return undefined;
  return Uint8Array.from(filled.flatMap((group) => [group >> 8, group & 0xff]));
}

const withoutDot = (name: string): string => name.toLowerCase().replace(/\.$/, '');

/**
 * Whether the leaf of `testcase` could carry the peer name the case expects, read more broadly than
 * any relying party reads one, so that a chain is set aside for its name only when no reading finds
 * the name: a case that expects none, or a name of a kind this does not read, could; a DNS name
 * could when an alternative name is it, whatever the case of its letters or a dot after it, or holds
 * a `*`; an IP address could when an alternative name has its octets. A subject's common name is
 * not read: the suite takes none as a name.
 */
export function mayCarryPeerName(testcase: Pick<LimboCase, 'peer_certificate' | 'expected_peer_name'>): boolean {
  const expected = testcase.expected_peer_name;
  if (expected === null) return true;
  let leaf: ParsedCertificate;
  try {
    leaf = parseCertificate(certificateDer(testcase.peer_certificate));
  } catch {
    return true;
  }
  const { dns, ips } = alternativeNames(leaf);
  if (expected.kind === 'DNS') {
    const wanted = withoutDot(expected.value);
    return dns.some((name) => name.includes('*') || withoutDot(name) === wanted);
  }
  if (expected.kind === 'IP') {
    const wanted = ipOctets(expected.value);
    return wanted === undefined || ips.some((octets) => sameBytes(octets, wanted));
  }
  return true;
}

/** What explains a case the reading and the suite part on: the lists and features of `./x509-limbo-scope.ts`, unless a test gives others. */
export interface LimboScope {
  readonly unofferedFeatures: Readonly<Record<string, string>>;
  readonly acceptedOutOfScope: readonly LimboExplanation[];
  readonly refusedStricter: readonly LimboExplanation[];
}

/** The scope the pinned suite is read by. */
export const LIMBO_SCOPE: LimboScope = { unofferedFeatures: UNOFFERED_FEATURES, acceptedOutOfScope: ACCEPTED_OUT_OF_SCOPE, refusedStricter: REFUSED_STRICTER };

const PEER_NAME_REASON =
  'The leaf could not carry the name the case expects, by any reading of a name. The verifier matches no host name: an X.509-SVID names its workload by its one URI, which verifyX509Svid answers with.';
const NAME_CONSTRAINTS_REASON =
  'A CA of the chain constrains a name that is not a URI, or gives a subtree a minimum or a maximum. The verifier applies URI constraints alone, and refuses every path through a CA that states any other, since a constraint it does not apply is not met.';
const CA_USAGE_REASON =
  "A CA of the chain states extended key usages without client authentication, as a public CA that issues for servers alone does. The suite checks the chain for a server; the verifier authenticates a TLS client, which such a CA issues no certificate for.";

/**
 * How the verifier's reading of a case stands against what the suite expects of it: it agrees; it
 * accepts what the suite refuses, for a reason that puts the case out of its scope; it refuses
 * what the suite accepts, for a rule that makes it stricter; or nothing explains the difference.
 * An explanation is a rule of this harness, a feature the verifier does not offer, or a listed
 * case (`by`), and `key` is the rule's or the list's short name, or the feature's.
 */
export type LimboStanding =
  | { readonly kind: 'agrees' }
  | { readonly kind: 'out-of-scope' | 'stricter'; readonly by: 'rule' | 'feature' | 'listed'; readonly key: string; readonly reason: string }
  | { readonly kind: 'unexplained' };

/** The CA certificates a case offers, presented or trusted, that parse. */
function offeredCas(testcase: LimboCase): ParsedCertificate[] {
  return [...testcase.untrusted_intermediates, ...testcase.trusted_certs].flatMap((pem) => {
    try {
      return [parseCertificate(certificateDer(pem))];
    } catch {
      return [];
    }
  });
}

/**
 * How `verdict`, the reading of `testcase`, stands against the suite. A difference is explained,
 * in this order: by a rule of this harness, which for a chain accepted is a leaf that could not
 * carry the expected name, and for a chain refused is a rule that makes the verifier stricter,
 * where the refusal is the one that rule gives and a CA of the chain is one it refuses; by a
 * feature the verifier does not offer; and by the lists of `scope`. A listed case is therefore
 * one that nothing before explains.
 */
export function limboStanding(testcase: LimboCase, verdict: LimboVerdict, scope: LimboScope = LIMBO_SCOPE): LimboStanding {
  if ((testcase.expected_result === 'SUCCESS') === verdict.accepted) return { kind: 'agrees' };
  const kind = verdict.accepted ? 'out-of-scope' : 'stricter';
  if (verdict.accepted && !mayCarryPeerName(testcase)) return { kind, by: 'rule', key: 'peer-name', reason: PEER_NAME_REASON };
  if (!verdict.accepted) {
    const cas = offeredCas(testcase);
    if (verdict.why === 'chain' && cas.some((ca) => ca.nameConstraints?.other === true)) return { kind, by: 'rule', key: 'name-constraints', reason: NAME_CONSTRAINTS_REASON };
    if (verdict.why === 'may-not-issue' && cas.some((ca) => !allowsClientAuth(ca))) return { kind, by: 'rule', key: 'ca-usage', reason: CA_USAGE_REASON };
  }
  const feature = testcase.features.find((name) => Object.hasOwn(scope.unofferedFeatures, name));
  if (feature !== undefined) return { kind, by: 'feature', key: feature, reason: scope.unofferedFeatures[feature] as string };
  const listed = (verdict.accepted ? scope.acceptedOutOfScope : scope.refusedStricter).find((group) => group.cases.includes(testcase.id));
  if (listed !== undefined) return { kind, by: 'listed', key: listed.key, reason: listed.reason };
  return { kind: 'unexplained' };
}

/** What reading a whole suite finds. */
export interface LimboReport {
  /** How many cases stand each way: `agrees`, and `out-of-scope:<key>` and `stricter:<key>`, a feature's key written `feature:<name>`. */
  readonly tally: Record<string, number>;
  /** Each case nothing explains, as a line: its ID, what the suite expects, and what the reading says. */
  readonly unexplained: readonly string[];
  /** Each listed case and each unoffered feature of the scope that explained nothing: an entry to remove. */
  readonly stale: readonly string[];
}

/**
 * Read every case of `suite`, a case with no time of its own at `now`, and say how each stands.
 * An entry of `scope` that explains no case is stale: the case it names is no longer in the suite,
 * is read as the suite expects, or is explained before the lists are asked.
 */
export async function readLimboSuite(suite: LimboSuite, now: number, scope: LimboScope = LIMBO_SCOPE): Promise<LimboReport> {
  const tally: Record<string, number> = {};
  const unexplained: string[] = [];
  const unusedFeatures = new Set(Object.keys(scope.unofferedFeatures));
  const unusedCases = new Set([...scope.acceptedOutOfScope, ...scope.refusedStricter].flatMap((group) => group.cases));
  for (const testcase of suite.testcases) {
    const verdict = await limboVerdict(testcase, validationTime(testcase, now));
    const standing = limboStanding(testcase, verdict, scope);
    const counted = standing.kind === 'agrees' || standing.kind === 'unexplained' ? standing.kind : `${standing.kind}:${standing.by === 'feature' ? 'feature:' : ''}${standing.key}`;
    tally[counted] = (tally[counted] ?? 0) + 1;
    if (standing.kind === 'unexplained') {
      unexplained.push(`${testcase.id}: the suite expects ${testcase.expected_result}, and the verifier's reading ${verdict.accepted ? `accepts a path of ${verdict.pathLength}` : `refuses it as ${verdict.why}`}`);
    } else if (standing.kind !== 'agrees') {
      if (standing.by === 'feature') unusedFeatures.delete(standing.key);
      if (standing.by === 'listed') unusedCases.delete(testcase.id);
    }
  }
  return { tally, unexplained, stale: [...[...unusedFeatures].map((feature) => `feature ${feature}`), ...unusedCases] };
}
