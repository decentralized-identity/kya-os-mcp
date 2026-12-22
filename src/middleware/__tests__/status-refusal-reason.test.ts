/**
 * The delegation gate signs its refusal of a delegation whose status list is refused. A response
 * proof signs the reason in RFC 8785 form, which refuses a lone surrogate, so the reason must be
 * well-formed text. The status-list reader refuses a list served with another `id` or `issuer`
 * before its proof is checked, so its words quote what the host answered: the gate signs only that
 * the list could not be read or checked, and the operator's log gets the reader's words, where a
 * value is quoted as a JSON string of at most its first 64 characters, counted as code points, so a
 * cut just after a character outside the Basic Multilingual Plane keeps that character whole, and a
 * lone surrogate is escaped, as `\ud83d`. The shipped CheqdStatusListResolver reads its pinned
 * issuer's list; only the network is faked. A custom resolver whose answer is not a boolean is
 * refused the same way: the gate signs that the status could not be read.
 */
import { describe, it, expect } from 'vitest';
import type { KyaOsToolHandler } from '../with-kya-os.js';
import { CheqdStatusListResolver } from '../../integrations/cheqd/statuslist-resolver.js';
import { createDidKeyResolver } from '../../delegation/did-key-resolver.js';
import type { StatusListResolver } from '../../delegation/vc-verifier.js';
import { statusListGzipCodec } from '../../utils/statuslist-gzip.js';
import { createRealIdentity, createRealStatusListManager } from '../../__tests__/audit/helpers/crypto-helpers.js';
import { delegationRecord, signedCredential } from '../../__tests__/utils/delegation-credentials.js';
import type { FetchProvider } from '../../providers/base.js';
import type { CredentialStatus } from '../../types/protocol.js';
import { withWarnings } from '../../__tests__/utils/logged-lines.js';
import { createMiddleware, crypto, handshake, proofOf, served, verifyReceived } from './helpers/received-proof.js';
import { WITHHELD_SUFFIX } from '../../utils/thrown-words.js';

const EMOJI = '\u{1F600}';
const LONE_HIGH = '\uD83D';
const LONE_LOW = '\uDE00';
const SCOPE = 'vault:read';
const CONSENT = { scopeId: SCOPE, consentUrl: 'https://example.com/consent' };
const ran: KyaOsToolHandler = async () => ({ content: [{ type: 'text', text: 'ran' }] });

/**
 * The gate's response to a delegation whose status list the resolver pinned to the list's issuer
 * reads with `change` made to it, and the issuer and URL of that list.
 */
async function refusing(change: (list: Record<string, unknown>) => Record<string, unknown>) {
  const statusIssuer = await createRealIdentity(crypto);
  const { manager, storage } = createRealStatusListManager(crypto, statusIssuer, { statusListBaseUrl: 'https://status.example' });
  const entry = await manager.allocateStatusEntry('revocation');
  const stored = await storage.getStatusList(entry.statusListCredential);
  if (!stored) throw new Error('fixture: status list not stored');
  const fetchProvider = {
    fetch: async () => new Response(JSON.stringify(change({ ...stored }))),
  } as unknown as FetchProvider;
  const statusListResolver = new CheqdStatusListResolver({
    fetchProvider,
    didResolver: createDidKeyResolver(),
    cryptoProvider: crypto,
    expectedIssuerDid: statusIssuer.did,
    decompressor: statusListGzipCodec,
    cacheTtlMs: 0,
  });
  const { result: answered, logged } = await withWarnings(() => gateAnswer(statusListResolver, entry));
  return { ...answered, logged, statusIssuer: statusIssuer.did, url: entry.statusListCredential };
}

/** What the gate signs for a list the reader refused before checking its proof, at `url`. */
const unread = (url: string): string =>
  `Delegation del-1 invalid: Status check error: the status list at "${url}" could not be read or checked${WITHHELD_SUFFIX}`;

/** The gate's response to a delegation whose status is `entry`, read by `statusListResolver`. */
async function gateAnswer(statusListResolver: StatusListResolver, entry: CredentialStatus) {
  const kyaos = await served(await createMiddleware({ delegation: { statusListResolver } }));
  const sessionId = await handshake(kyaos);
  const grantor = await createRealIdentity(crypto);
  const agent = await createRealIdentity(crypto);
  const delegation = await signedCredential(grantor, {
    record: delegationRecord(grantor.did, {
      id: 'del-1',
      subjectDid: agent.did,
      vcId: 'urn:uuid:del-1',
      constraints: { scopes: [SCOPE], notAfter: Math.floor(Date.now() / 1000) + 3600 },
    }),
    credentialStatus: entry,
  });
  const sent = { path: '/secret', _kyaos_delegation: delegation };
  const result = (await kyaos.wrapWithDelegation('vault', CONSENT, ran)(sent, sessionId)) as Record<string, unknown>;
  return { result, signer: kyaos.identity.did, sent };
}

/** That the gate refused the delegation with `reason` and signed it in a response proof that verifies. */
async function expectSignedRefusal(refusal: Awaited<ReturnType<typeof gateAnswer>>, reason: string): Promise<void> {
  const { result, signer, sent } = refusal;
  expect(JSON.parse((result.content as Array<{ text: string }>)[0]!.text)).toEqual({
    error: 'delegation_invalid', reason, ...(reason.endsWith(WITHHELD_SUFFIX) ? { unchecked: true } : {}),
  });
  expect(proofOf(result)?.meta.reason).toBe(reason);
  const verified = await verifyReceived(result, { signer, toolName: 'vault', params: sent, binds: 'nothing' });
  expect(verified.valid, verified.reason).toBe(true);
}

describe('the delegation gate refusing a status list', () => {
  it('signs that the list could not be read, and logs its id cut just after a character outside the Basic Multilingual Plane', async () => {
    const refusal = await refusing((list) => ({ ...list, id: `${'p'.repeat(63)}${EMOJI}${'q'.repeat(100_000)}` }));
    await expectSignedRefusal(refusal, unread(refusal.url));
    expect(refusal.logged).toContain(`status list id "${'p'.repeat(63)}${EMOJI}"... is not the URL it was fetched from ("${refusal.url}")`);
  });

  it('signs that the list could not be read, and logs its id with a lone surrogate escaped', async () => {
    const refusal = await refusing((list) => ({ ...list, id: `https://status.example/x${LONE_HIGH}y` }));
    await expectSignedRefusal(refusal, unread(refusal.url));
    expect(refusal.logged).toContain(`status list id "https://status.example/x\\ud83dy" is not the URL it was fetched from ("${refusal.url}")`);
  });

  it("signs that the list could not be read, and logs its issuer with a lone surrogate escaped", async () => {
    const refusal = await refusing((list) => ({ ...list, issuer: `did:key:z6Mk${LONE_LOW}y` }));
    await expectSignedRefusal(refusal, unread(refusal.url));
    expect(refusal.logged).toContain(
      `status list issuer "did:key:z6Mk\\ude00y" does not keep this list's URL: "${refusal.statusIssuer}" does, as the issuer this resolver is configured with`,
    );
  });

  it.each([
    ['undefined', undefined, 'of type undefined'],
    ['null', null, 'of type null'],
    ['0', 0, 'of type number'],
    ['an empty string', '', '""'],
    ['the string "false"', 'false', '"false"'],
    ['an empty object', {}, 'of type object'],
  ])('signs its refusal of a status the resolver answers %s for, which it cannot read', async (_label, answer, named) => {
    const entry: CredentialStatus = {
      id: 'https://status.example/1#7',
      type: 'BitstringStatusListEntry',
      statusPurpose: 'revocation',
      statusListIndex: '7',
      statusListCredential: 'https://status.example/1',
    };
    const refusal = await gateAnswer({ checkStatus: async () => answer as boolean }, entry);
    await expectSignedRefusal(
      refusal,
      `Delegation del-1 invalid: Credential status could not be read: the status list resolver's answer (${named}) is neither true nor false`,
    );
  });
});
