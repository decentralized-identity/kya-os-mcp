/**
 * A Card whose DID is a did:webvh (SPEC-ENTITY-CARD.md §5.5): resolved from its verified log, bound
 * to that DID and no other, and never read through the did:web DID of its location; its CIMD
 * `client_id`, its mounts, and how it compares with other DIDs.
 */

import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { DID_RESOLUTION_TIMEOUT_MS } from '../../delegation/did-resource-policy.js';
import { WebvhVersionsSeen } from '../../delegation/did-webvh-seen.js';
import {
  createWebvhLog,
  deactivateWebvhLog,
  updateWebvhLog,
  webvhKey,
  webvhLogText,
  webvhLogUrl,
  type WebvhLog,
} from '../../delegation/__tests__/helpers/webvh-logs.js';
import type { SafeFetch } from '../../utils/safe-fetch.js';
import { bindClientId, cardFromClientMetadata, didFromClientId, verifyCimdBind } from '../cimd.js';
import { withKyaOsCard } from '../middleware.js';
import { didWebToCardUrl, parseCard, resolveCard } from '../resolve.js';
import { didNormalForm, sameDid } from '../same-did.js';

const updateKey = webvhKey('card-update-1');
const documentKey = webvhKey('card-document-1');
const CARD_URL = 'https://agent.example.com/agents/pay-1/card.json';
const DID_WEB = 'did:web:agent.example.com:agents:pay-1';

let log: WebvhLog;

beforeAll(async () => {
  log = await createWebvhLog({
    location: { host: 'agent.example.com', paths: ['agents', 'pay-1'] },
    updateKey,
    documentKey,
    created: '2026-01-01T00:00:00Z',
    extra: { service: [{ id: '#kya-os-card', type: 'KyaOsEntityCard', serviceEndpoint: CARD_URL }] },
  });
});

/** A SafeFetch serving `files`, URL to body (a string as sent, anything else as JSON), recording each request. */
function serving(files: Record<string, unknown>, options: { text?: boolean } = {}) {
  const requested: string[] = [];
  const fetch: SafeFetch = async (url) => {
    requested.push(url);
    const body = files[url];
    const text = typeof body === 'string' ? body : JSON.stringify(body);
    return {
      ok: body !== undefined,
      status: body === undefined ? 404 : 200,
      json: async () => JSON.parse(text) as unknown,
      ...(options.text === false ? {} : { text: async () => text }),
    };
  };
  return { fetch, requested };
}

/** The log of the fixture DID and a Card naming `cardId`, where they are served. */
function home(cardId: string, logText = webvhLogText(log.log)): Record<string, unknown> {
  return {
    [webvhLogUrl(log.did)]: logText,
    [CARD_URL]: { id: cardId, entityType: 'agent', name: 'Pay' },
  };
}

describe('resolveCard for a did:webvh DID', () => {
  it('reads the log, verifies it, and fetches the Card its last entry names', async () => {
    const { fetch, requested } = serving(home(log.did));
    const card = await resolveCard(log.did, { fetch });
    expect(card.id).toBe(log.did);
    expect(requested).toEqual([webvhLogUrl(log.did), CARD_URL]);
  });

  it('resolves the same way from { did }, an inline summary and AgentFacts', async () => {
    for (const input of [{ did: log.did }, { serverMeta: { 'org.kya-os/card': { id: log.did } } }, { agentFacts: { id: log.did } }]) {
      const { fetch, requested } = serving(home(log.did));
      expect((await resolveCard(input, { fetch })).id).toBe(log.did);
      expect(requested).toEqual([webvhLogUrl(log.did), CARD_URL]);
    }
  });

  it('refuses a Card that names the did:web DID of the same location', async () => {
    const { fetch } = serving(home(DID_WEB));
    await expect(resolveCard(log.did, { fetch })).rejects.toThrow(/identity mismatch/);
  });

  it('never reads the did:web document of its location in place of its log', async () => {
    const files = {
      'https://agent.example.com/agents/pay-1/did.json': {
        id: DID_WEB,
        alsoKnownAs: [log.did],
        service: [{ id: '#kya-os-card', type: 'KyaOsEntityCard', serviceEndpoint: CARD_URL }],
      },
      [CARD_URL]: { id: log.did, entityType: 'agent', name: 'Pay' },
    };
    const { fetch, requested } = serving(files);
    await expect(resolveCard(log.did, { fetch })).rejects.toThrow(/^resolveCard: GET .*did\.jsonl -> 404/);
    expect(requested).toEqual([webvhLogUrl(log.did)]);
  });

  it('refuses a DID whose log fails a check, and fetches no Card', async () => {
    const tampered = structuredClone(log.log);
    tampered[0]!.proof![0]!.proofValue = `z${'1'.repeat(86)}`;
    const { fetch, requested } = serving(home(log.did, webvhLogText(tampered)));
    await expect(resolveCard(log.did, { fetch })).rejects.toThrow(/^resolveCard: the did:webvh DID .* is refused: its log fails verification/);
    expect(requested).toEqual([webvhLogUrl(log.did)]);
  });

  it('holds a log to the bounds didWebvh sets', async () => {
    const longer = await updateWebvhLog(log, { signer: updateKey, updated: '2026-02-01T00:00:00Z' });
    const { fetch } = serving(home(log.did, webvhLogText(longer.log)));
    await expect(resolveCard(log.did, { fetch, didWebvh: { maxLogEntries: 1, versionsSeen: new WebvhVersionsSeen() } })).rejects.toThrow(/holds more than 1 entries/);
    await expect(resolveCard(log.did, { fetch, didWebvh: { maxSignatureChecks: 1, versionsSeen: new WebvhVersionsSeen() } })).rejects.toThrow(/more than the 1 signature checks/);
    await expect(resolveCard(log.did, { fetch, didWebvh: { maxLogEntries: 0 } })).rejects.toThrow(/ResolveCardDeps\.didWebvh\.maxLogEntries/);
  });

  it('refuses a DID with no witnesses where witnesses are required', async () => {
    const { fetch } = serving(home(log.did));
    await expect(resolveCard(log.did, { fetch, didWebvh: { requireWitnesses: true } })).rejects.toThrow(/names no witnesses/);
  });

  it('refuses a log older than one the verifier has seen, given the same seen versions on each call', async () => {
    const longer = await updateWebvhLog(log, { signer: updateKey, updated: '2026-02-01T00:00:00Z' });
    const versionsSeen = new WebvhVersionsSeen();
    expect((await resolveCard(log.did, { fetch: serving(home(log.did, webvhLogText(longer.log))).fetch, didWebvh: { versionsSeen } })).id).toBe(log.did);
    await expect(resolveCard(log.did, { fetch: serving(home(log.did)).fetch, didWebvh: { versionsSeen } })).rejects.toThrow(
      /ends at version 1, before version 2, which this verifier has seen/,
    );
  });

  it('holds each call to the versions the process has seen when the caller passes no store of its own', async () => {
    const location = { host: 'shared-card.example.com' };
    const first = await createWebvhLog({ location, updateKey, documentKey, created: '2026-01-01T00:00:00Z', extra: { service: [{ id: '#kya-os-card', type: 'KyaOsEntityCard', serviceEndpoint: CARD_URL }] } });
    const second = await updateWebvhLog(first, { signer: updateKey, updated: '2026-02-01T00:00:00Z' });
    const files = (entries: WebvhLog['log']) => ({ [webvhLogUrl(first.did)]: webvhLogText(entries), [CARD_URL]: { id: first.did, entityType: 'agent', name: 'Pay' } });
    expect((await resolveCard(first.did, { fetch: serving(files(second.log)).fetch })).id).toBe(first.did);
    await expect(resolveCard(first.did, { fetch: serving(files(first.log)).fetch })).rejects.toThrow(
      /ends at version 1, before version 2, which this verifier has seen/,
    );
  });

  describe('under its one deadline', () => {
    afterEach(() => {
      vi.useRealTimers();
    });

    it('refuses the DID when the store of versions never answers, once the deadline has passed', async () => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] });
      let asked!: () => void;
      const admitted = new Promise<void>((resolve) => {
        asked = resolve;
      });
      const hung = {
        admit: () => {
          asked();
          return new Promise<undefined>(() => undefined);
        },
        lastSeen: () => undefined,
      };
      const resolution = resolveCard(log.did, { fetch: serving(home(log.did)).fetch, didWebvh: { versionsSeen: hung } });
      const settled = resolution.then(() => 'resolved', (error: Error) => error.message);
      await admitted;
      await vi.advanceTimersByTimeAsync(DID_RESOLUTION_TIMEOUT_MS);
      expect(await settled).toMatch(/store of the versions .* did not answer/);
    });
  });

  it('refuses the log from before a deactivation it has seen, given the same seen versions on each call', async () => {
    const deactivated = await deactivateWebvhLog(log, updateKey, '2026-02-01T00:00:00Z');
    const versionsSeen = new WebvhVersionsSeen();
    await expect(resolveCard(log.did, { fetch: serving(home(log.did, webvhLogText(deactivated.log))).fetch, didWebvh: { versionsSeen } })).rejects.toThrow(
      /it is deactivated/,
    );
    await expect(resolveCard(log.did, { fetch: serving(home(log.did)).fetch, didWebvh: { versionsSeen } })).rejects.toThrow(
      /ends at version 1, before version 2, which this verifier has seen/,
    );
  });

  it('refuses a SafeFetch that answers no text(), which the log is read as', async () => {
    const { fetch } = serving(home(log.did), { text: false });
    await expect(resolveCard(log.did, { fetch })).rejects.toThrow(/answered no text\(\)/);
  });

  it('refuses a did:webvh DID URL, and one that names no location, before any read', async () => {
    const { fetch, requested } = serving(home(log.did));
    await expect(resolveCard(`${log.did}#key-1`, { fetch })).rejects.toThrow(/is a DID URL/);
    await expect(resolveCard('did:webvh:Qm0OIl:agent.example.com', { fetch })).rejects.toThrow(/names no URL/);
    expect(requested).toEqual([]);
  });
});

describe('a did:webvh Card', () => {
  it('is a Card, and compares equal only to its own DID', () => {
    expect(parseCard({ id: log.did, entityType: 'agent', name: 'Pay', responsibleParty: log.did }).id).toBe(log.did);
    expect(sameDid(log.did, log.did.replace('agent.example.com', 'AGENT.example.com'))).toBe(true);
    expect(sameDid(log.did, DID_WEB)).toBe(false);
    expect(didNormalForm(log.did).split(':')[2]).toBe(log.did.split(':')[2]);
    const scid = log.did.split(':')[2]!;
    expect(sameDid(log.did, log.did.replace(scid, scid.toLowerCase()))).toBe(false);
  });

  it('has no conventional card URL, so it names its serviceEndpoint to mount one', () => {
    const card = parseCard({ id: log.did, entityType: 'agent', name: 'Pay' });
    expect(() => didWebToCardUrl(log.did)).toThrow(/a did:webvh has no conventional card URL/);
    expect(() => withKyaOsCard(card, { byRef: true })).toThrow(/did:webvh card names as serviceEndpoint/);
    expect(withKyaOsCard(card).didServiceEntry).toBeUndefined();
    const mount = withKyaOsCard(card, { byRef: true, serviceEndpoint: CARD_URL });
    expect(mount.didServiceEntry).toEqual({ id: '#kya-os-card', type: 'KyaOsEntityCard', serviceEndpoint: CARD_URL });
    expect(mount.serverMeta).toEqual({ 'org.kya-os/card': { 'org.kya-os/cardRef': CARD_URL } });
    expect(mount.mountDidDocument({ id: log.did }).service).toEqual([mount.didServiceEntry]);
  });
});

describe('CIMD for a did:webvh', () => {
  const CLIENT_ID = 'https://agent.example.com/agents/pay-1';

  it("binds the DID one way, to its location's HTTPS URL", () => {
    expect(bindClientId(log.did)).toBe(CLIENT_ID);
    expect(didFromClientId(CLIENT_ID)).toBe(DID_WEB);
    expect(() => bindClientId('did:webvh:QmScid')).toThrow(/names no location/);
  });

  it('takes a declared did:webvh on the client_id origin, and refuses one on another', () => {
    const meta = { client_id: CLIENT_ID, client_name: 'Pay', jwks_uri: `${CLIENT_ID}/jwks.json`, _meta: { 'org.kya-os/did': log.did } };
    expect(cardFromClientMetadata(meta).id).toBe(log.did);
    expect(() => cardFromClientMetadata({ ...meta, client_id: 'https://other.example.com/agents/pay-1' })).toThrow(/is not on the origin/);
  });

  it('verifies the bind against the did:webvh document, and refuses the did:web of its location in its place', () => {
    const cimd = { clientId: CLIENT_ID, jwksUri: `${CLIENT_ID}/jwks.json` };
    expect(verifyCimdBind(cimd, { id: log.did, alsoKnownAs: [CLIENT_ID] }, log.did)).toEqual({ ok: true, reasons: [] });
    const parallel = verifyCimdBind(cimd, { id: DID_WEB, alsoKnownAs: [CLIENT_ID, log.did] }, log.did);
    expect(parallel.ok).toBe(false);
    expect(parallel.reasons[0]).toMatch(/is not the card's DID/);
  });
});
