/**
 * The X.509-SVID verifier's certificate reader and path search, read against every case of
 * x509-limbo at the commit `./x509-limbo.pin.json` pins (`./helpers/x509-limbo.ts` says how a case
 * is read). The suite is the independent oracle of the path rules: its 9,807 chains were written
 * by no one who wrote the verifier.
 *
 * The run fails on a case the reading and the suite part on that nothing explains, in either
 * direction, and on an explanation that explains no case. The tally below is the whole account,
 * so a change to the verifier that moves a case shows as a line of this file's diff.
 *
 * The suite file is fetched, not committed, so this is not part of `npm test`:
 * `npm run test:x509-limbo` fetches it and runs this, and CI runs that as a job of its own.
 */
import { describe, expect, it } from 'vitest';
import { LIMBO_PIN, loadPinnedLimboSuite, readLimboSuite } from './helpers/x509-limbo.js';

describe(`x509-limbo at ${LIMBO_PIN.commit.slice(0, 12)}`, () => {
  it('is read as the suite expects, but where the verifier is out of its scope or stricter, each case for a stated reason', async () => {
    const suite = loadPinnedLimboSuite();
    const report = await readLimboSuite(suite, Date.now());

    expect(report.unexplained).toEqual([]);
    expect(report.stale).toEqual([]);
    expect(report.tally).toEqual({
      agrees: 8853,
      // The suite refuses, the reading accepts: out of the verifier's scope.
      'out-of-scope:peer-name': 82,
      'out-of-scope:feature:has-crl': 15,
      'out-of-scope:feature:has-policy-constraints': 1,
      'out-of-scope:feature:max-chain-depth': 2,
      'out-of-scope:feature:pedantic-public-suffix-wildcard': 2,
      'out-of-scope:feature:pedantic-rfc5280': 1,
      'out-of-scope:feature:pedantic-serial-number': 2,
      'out-of-scope:feature:pedantic-webpki-eku': 3,
      'out-of-scope:feature:pedantic-webpki-subscriber-key': 1,
      'out-of-scope:anchor-profile': 2,
      'out-of-scope:empty-subject': 2,
      'out-of-scope:host-names': 17,
      'out-of-scope:key-identifiers': 11,
      'out-of-scope:leaf-name-constraints': 2,
      'out-of-scope:leaf-profile': 3,
      'out-of-scope:server-usage': 1,
      'out-of-scope:unread-extension': 1,
      // The suite accepts, the reading refuses: the verifier is stricter.
      'stricter:name-constraints': 799,
      'stricter:ca-usage': 3,
      'stricter:feature:has-mldsa': 3,
      'stricter:instant': 1,
    });
    expect(Object.values(report.tally).reduce((total, count) => total + count, 0)).toBe(suite.testcases.length);
  }, 120_000);
});
