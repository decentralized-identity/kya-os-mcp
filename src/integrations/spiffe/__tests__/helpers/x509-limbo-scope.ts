/**
 * Where the X.509-SVID verifier's reading of a chain parts from what x509-limbo expects of it, and
 * why, for the suite at the commit `../x509-limbo.pin.json` names. `./x509-limbo.ts` reads a case
 * against these, and `../x509-limbo.suite.ts` fails on a case nothing here explains and on an entry
 * here that explains none.
 *
 * The suite tests a relying party of the Web PKI: one that matches a server's host name, reads
 * CRLs, and holds certificates to RFC 5280's and the CA/Browser Forum's profiles. The verifier
 * authenticates a TLS client by the one URI of its X.509-SVID, against the authorities its own
 * trust domain publishes. So it is out of the suite's scope in the three ways below, and stricter
 * than the suite in the ways `./x509-limbo.ts` names. Nothing else is let pass.
 */

/** A group of cases one reason explains. */
export interface LimboExplanation {
  /** A short name the tally counts the group by. */
  readonly key: string;
  readonly reason: string;
  readonly cases: readonly string[];
}

/**
 * Features of the suite the verifier does not offer. A case that carries one is explained
 * whichever way the reading parts from the suite; a case that carries one and is read as the suite
 * expects still counts as agreeing.
 */
export const UNOFFERED_FEATURES: Readonly<Record<string, string>> = {
  'has-crl': 'No CRL or OCSP response is read (README, "X.509-SVID paths").',
  'max-chain-depth': 'The verifier takes no depth from its caller: a chain is at most 8 certificates (MAX_X509_CHAIN_LENGTH).',
  'has-policy-constraints':
    'No certificate policy is processed. A policy extension marked critical refuses the path, and one that is not is passed over, as RFC 5280 §4.2 has an extension that is not critical and not known be.',
  'has-mldsa': 'ML-DSA keys and signatures are not taken (README, "X.509-SVID paths": the algorithms a path may be signed by).',
  'pedantic-serial-number': 'A serial number tells a CA its own certificates apart, for a CRL the verifier does not read. A negative one is refused, as no DER a CA writes; one of zero, or longer than 20 octets, is not.',
  'pedantic-rfc5280': 'What RFC 5280 asks of a certificate and the suite itself calls pedantic: here, an authority key identifier that is missing, which finds no issuer and proves none.',
  'pedantic-webpki-eku': "The CA/Browser Forum's rules for a server certificate's extended key usages. The verifier reads them for a TLS client, on the leaf and on every CA of the path.",
  'pedantic-public-suffix-wildcard': 'No DNS name is read, so no wildcard is matched.',
  'pedantic-webpki-subscriber-key': "The CA/Browser Forum's rule for a subscriber's RSA key. The verifier holds an RSA key to 2,048 to 8,192 bits and an odd public exponent from 3 to 65537.",
};

/**
 * Cases the suite refuses and the verifier's reading accepts, each for a reason that is the
 * verifier's design and not a rule it misses. A case is listed only when its leaf could carry the
 * name the case expects and it carries no feature above: those two explain a case before this does.
 */
export const ACCEPTED_OUT_OF_SCOPE: readonly LimboExplanation[] = [
  {
    key: 'key-identifiers',
    reason:
      'An issuer is found by the DER of its name and proved by its signature. Key identifiers are a hint for finding one (RFC 5280 §4.2.1.1, §4.2.1.2), ' +
      'so one that is missing, marked critical, written in another of its forms or at odds with the issuer changes no path the verifier builds.',
    cases: [
      'rfc5280::aki::critical-aki',
      'rfc5280::aki::leaf-missing-aki',
      'rfc5280::aki::intermediate-missing-aki',
      'rfc5280::ski::critical-ski',
      'rfc5280::ski::root-missing-ski',
      'rfc5280::ski::intermediate-missing-ski',
      'webpki::aki::root-with-aki-missing-keyidentifier',
      'webpki::aki::root-with-aki-authoritycertissuer',
      'webpki::aki::root-with-aki-authoritycertserialnumber',
      'webpki::aki::root-with-aki-all-fields',
      'webpki::aki::root-with-aki-ski-mismatch',
    ],
  },
  {
    key: 'leaf-profile',
    reason:
      'A leaf that is a CA, or whose key usage has keyCertSign. verifyX509Svid refuses it as `leaf` before it searches for a path (X509-SVID §4.1, §4.3), ' +
      'which x509-svid.test.ts holds it to; the path search this harness runs is not asked about a leaf.',
    cases: ['rfc5280::leaf-ku-keycertsign', 'webpki::ee-basicconstraints-ca', 'webpki::ca-as-leaf'],
  },
  {
    key: 'server-usage',
    reason: 'The case asks whether the leaf may authenticate a server, and the leaf states client authentication alone. The verifier authenticates a TLS client.',
    cases: ['rfc5280::eku::ee-wrong-eku'],
  },
  {
    key: 'leaf-name-constraints',
    reason: 'Name constraints bind what is issued below the certificate that states them, and the verifier takes no leaf as an issuer, so a leaf that states them constrains nothing.',
    cases: ['rfc5280::nc::not-allowed-in-ee-noncritical', 'rfc5280::nc::not-allowed-in-ee-critical'],
  },
  {
    key: 'unread-extension',
    reason: 'Authority information access is not read: the verifier fetches no certificate. An extension it does not read and that is not critical is passed over (RFC 5280 §4.2).',
    cases: ['webpki::malformed-aia'],
  },
  {
    key: 'host-names',
    reason:
      'How a DNS name, an IP address or a common name is written, and whether a wildcard matches. None is read: an X.509-SVID names its workload by its one URI, ' +
      'which verifyX509Svid answers with, and no host name is matched. The harness sets aside a chain whose leaf could not carry the expected name; in these the leaf carries it, or a wildcard.',
    cases: [
      'rfc5280::san::underscore-dns',
      'webpki::cn::ipv4-hex-mismatch',
      'webpki::cn::ipv4-leading-zeros-mismatch',
      'webpki::cn::ipv6-uppercase-mismatch',
      'webpki::cn::ipv6-uncompressed-mismatch',
      'webpki::cn::ipv6-non-rfc5952-mismatch',
      'webpki::cn::punycode-not-in-san',
      'webpki::cn::utf8-vs-punycode-mismatch',
      'webpki::cn::not-in-san',
      'webpki::cn::case-mismatch',
      'webpki::san::wildcard-embedded-leftmost-san',
      'webpki::san::wildcard-not-in-leftmost-san',
      'webpki::san::wildcard-match-across-labels-san',
      'webpki::san::wildcard-embedded-ulabel-san',
      'webpki::san::san-critical-with-nonempty-subject',
      'webpki::san::san-wildcard-only',
      'webpki::san::san-wildcard-only-tld',
    ],
  },
  {
    key: 'empty-subject',
    reason:
      'A subject is read only as the name an issuer is found by, compared as its DER. An empty one is found as any other is, and the signature decides; ' +
      'whether a leaf with no subject marks its alternative names critical changes nothing the verifier reads.',
    cases: ['rfc5280::san::noncritical-with-empty-subject', 'rfc5280::ca-empty-subject'],
  },
  {
    key: 'anchor-profile',
    reason:
      "What RFC 5280 and the CA/Browser Forum ask of a CA's own certificate, where the bundle's owner chose the trust anchor: basic constraints are applied whether or not they are marked critical, " +
      'and an RSA key is held to 2,048 to 8,192 bits, whatever its length divides by.',
    cases: ['rfc5280::root-non-critical-basic-constraints', 'webpki::forbidden-rsa-not-divisible-by-8-in-root'],
  },
];

/**
 * Cases the suite accepts and the verifier's reading refuses, beside those `./x509-limbo.ts`
 * explains by rule: a CA that constrains a name other than a URI, and a CA limited to usages
 * other than a TLS client's.
 */
export const REFUSED_STRICTER: readonly LimboExplanation[] = [
  {
    key: 'instant',
    reason:
      'The chain is checked 5 ms after the leaf expires, and the verifier compares instants. The suite calls the chain ambiguous, and accepts it as a relying party that drops the fraction of a second would.',
    cases: ['rfc5280::validity::notafter-fractional'],
  },
];
