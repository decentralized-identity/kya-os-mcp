/**
 * Who keeps the status list of a chain whose root a listed wallet's entry note admitted
 * (`delegation.trustedRootWallets`): the note states the root's own status entry, so the URL that
 * entry names, byte for byte, is kept by the note's wallet, the person's list signer. Every other URL
 * is kept as before. A `statusListIssuers` binding of that URL, or of its origin, must name the same
 * wallet: one that names another signer is a `configuration_error`, never a choice made in silence,
 * and no remedy offers one. A list the wallet keeps must state its id, and a status cache keys on the
 * wallet and its list.
 */

import { describe, expect, it, vi } from 'vitest';
import { statusListKeeperFor, type StatusCheckContext, type StatusListIssuers } from '../statuslist-keeper.js';
import { acceptStatusList, statusListExpectationFor } from '../statuslist-acceptance.js';
import { withStatusListIssuersRemedy } from '../statuslist-remedy.js';
import { RefusalError } from '../refusal.js';
import { withStatusCache } from '../../delegation/status-cache.js';
import type { StatusListResolver } from '../../delegation/vc-verifier.types.js';
import type { CredentialStatus } from '../../types/protocol.js';

const PERSON = 'did:web:person.example';
const WALLET = 'did:web:wallet.example';
const OTHER = 'did:web:other-wallet.example';
const ORIGIN = 'https://lists.wallet.example';
const LIST = `${ORIGIN}/1`;
/** A credential of a chain whose root a note of {@link WALLET} admitted, its root's own entry on {@link LIST}. */
const NOTED: StatusCheckContext = { credentialIssuer: PERSON, rootWallet: WALLET, rootWalletList: LIST };

/** The keeper of `url` for {@link NOTED} under `map`, or the code and words of the refusal it throws. */
function keeperOf(url: string, map?: StatusListIssuers, context: StatusCheckContext = NOTED) {
  try {
    return statusListKeeperFor(url, context, map);
  } catch (error) {
    return error instanceof RefusalError ? `${error.code}: ${error.message}` : `threw ${String(error)}`;
  }
}

const conflict = (bound: string) =>
  `configuration_error: statusListIssuers binds "${LIST}" to "${bound}", but the entry note that admitted the chain's root names "${WALLET}" as that list's signer`;

describe("the keeper of a noted root's list", () => {
  it("is the note's wallet for the URL the root's own entry names, byte for byte, and as before for every other URL", () => {
    expect([
      keeperOf(LIST),
      keeperOf(`${LIST}/`),
      keeperOf('https://LISTS.wallet.example/1'),
      keeperOf(LIST, undefined, { credentialIssuer: PERSON, rootWallet: WALLET }),
      keeperOf(LIST, undefined, { credentialIssuer: PERSON, rootWalletList: LIST }),
    ]).toEqual([
      { did: WALLET, why: 'root-wallet' },
      { did: PERSON, why: 'credential-issuer' },
      { did: PERSON, why: 'credential-issuer' },
      { did: PERSON, why: 'credential-issuer' },
      { did: PERSON, why: 'credential-issuer' },
    ]);
  });

  it('keeps a statusListIssuers binding of that URL or its origin to the same wallet, and refuses one to another signer as configuration_error', () => {
    expect([
      keeperOf(LIST, { [WALLET]: [LIST] }),
      keeperOf(LIST, { [WALLET]: [ORIGIN] }),
      keeperOf(LIST, { [PERSON]: [LIST] }),
      keeperOf(LIST, { [OTHER]: [ORIGIN] }),
      keeperOf(LIST, { [PERSON]: [`${ORIGIN}/2`] }),
    ]).toEqual([
      { did: WALLET, why: 'configured-url' },
      { did: WALLET, why: 'configured-origin' },
      conflict(PERSON),
      conflict(OTHER),
      { did: WALLET, why: 'root-wallet' },
    ]);
  });

  it('holds the list to stating its id, names the wallet in the refusal of another signer\'s list, and offers that refusal no remedy', () => {
    const expected = statusListExpectationFor({ statusListCredential: LIST, statusPurpose: 'revocation' }, NOTED);
    const signedBy = (issuer: string, id?: string) => ({ issuer, ...(id === undefined ? {} : { id }), credentialSubject: { statusPurpose: 'revocation' } });
    const refused = acceptStatusList(signedBy(PERSON, LIST), expected);
    const reason = refused.valid ? '' : refused.reason;
    const remedied = withStatusListIssuersRemedy(reason, { list: signedBy(PERSON, LIST), statusListCredential: LIST, context: NOTED, statusListIssuers: undefined, keeper: expected.keeper }, 1_000);
    expect({
      requireId: expected.requireId,
      held: acceptStatusList(signedBy(WALLET, LIST), expected),
      idless: acceptStatusList(signedBy(WALLET), expected),
      refused,
      remedied: remedied === reason,
    }).toEqual({
      requireId: true,
      held: { valid: true },
      idless: { valid: false, reason: `status list states no id, but must state the URL it was fetched from ("${LIST}")` },
      refused: {
        valid: false,
        reason: `status list issuer "${PERSON}" does not keep this list's URL: "${WALLET}" does, as the wallet whose entry note admitted the chain's root`,
      },
      remedied: true,
    });
  });

  it('is part of what withStatusCache keys a verdict by', async () => {
    const entry: CredentialStatus = { id: `${LIST}#7`, type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '7', statusListCredential: LIST };
    const resolver = { checkStatus: vi.fn<StatusListResolver['checkStatus']>(async () => false) };
    const cached = withStatusCache(resolver, { maxStalenessMs: 60_000 });
    for (const context of [NOTED, { ...NOTED, rootWallet: OTHER }, { ...NOTED, rootWalletList: `${ORIGIN}/2` }, NOTED]) await cached.checkStatus(entry, context);
    expect(resolver.checkStatus.mock.calls.map(([, context]) => context)).toEqual([
      NOTED,
      { ...NOTED, rootWallet: OTHER },
      { ...NOTED, rootWalletList: `${ORIGIN}/2` },
    ]);
  });
});
