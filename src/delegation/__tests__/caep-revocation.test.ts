import { describe, expect, it } from 'vitest';
import { CompactSign, generateKeyPair } from 'jose';
import {
  CAEP_EVENT_TYPES,
  CaepRevocationReceiver,
  createCaepRevocationReceiver,
} from '../caep-revocation.js';
import { assertOperatorList } from '../operator-list.js';
import { RefusalError } from '../../utils/refusal.js';

const ISSUER = 'https://idp.example';
const AUDIENCE = 'https://mcp.example';
const UTF8 = new TextEncoder();

async function signSet(
  privateKey: CryptoKey,
  payload: Record<string, unknown>,
  header: { alg?: string; typ?: string; kid?: string } = {},
): Promise<string> {
  const protectedHeader: Record<string, string> = {
    alg: header.alg ?? 'EdDSA',
  };
  if (header.typ !== undefined) protectedHeader.typ = header.typ;
  else protectedHeader.typ = 'secevent+jwt';
  if (header.kid !== undefined) protectedHeader.kid = header.kid;

  return new CompactSign(UTF8.encode(JSON.stringify(payload)))
    .setProtectedHeader(protectedHeader as { alg: string; typ?: string; kid?: string })
    .sign(privateKey);
}

describe('CaepRevocationReceiver (OpenID SSF / CAEP -> OperatorList)', () => {
  it('validates configuration options fail-closed', async () => {
    const { publicKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
    expect(() =>
      createCaepRevocationReceiver({ trustedIssuers: [], expectedAudience: AUDIENCE, key: publicKey }),
    ).toThrow(TypeError);
    expect(() =>
      createCaepRevocationReceiver({ trustedIssuers: [' '], expectedAudience: AUDIENCE, key: publicKey }),
    ).toThrow(TypeError);
    expect(() =>
      createCaepRevocationReceiver({ trustedIssuers: [ISSUER], expectedAudience: ' ', key: publicKey }),
    ).toThrow(TypeError);
    expect(() =>
      createCaepRevocationReceiver({ trustedIssuers: [ISSUER], expectedAudience: AUDIENCE }),
    ).toThrow(TypeError);
    expect(() =>
      createCaepRevocationReceiver({
        trustedIssuers: [ISSUER],
        expectedAudience: AUDIENCE,
        key: publicKey,
        verifySignature: async () => true,
      }),
    ).toThrow(TypeError);
    expect(() =>
      createCaepRevocationReceiver({
        trustedIssuers: [ISSUER],
        expectedAudience: AUDIENCE,
        key: publicKey,
        allowedAlgorithms: [],
      }),
    ).toThrow(TypeError);
    expect(() =>
      createCaepRevocationReceiver({
        trustedIssuers: [ISSUER],
        expectedAudience: AUDIENCE,
        key: publicKey,
        allowedAlgorithms: ['HS256'],
      }),
    ).toThrow(TypeError);
    expect(() =>
      createCaepRevocationReceiver({
        trustedIssuers: [ISSUER],
        expectedAudience: AUDIENCE,
        key: publicKey,
        allowedAlgorithms: ['none'],
      }),
    ).toThrow(TypeError);
    expect(() =>
      createCaepRevocationReceiver({
        trustedIssuers: [ISSUER],
        expectedAudience: AUDIENCE,
        key: publicKey,
        clockToleranceSeconds: -1,
      }),
    ).toThrow(RangeError);
    expect(() =>
      createCaepRevocationReceiver({
        trustedIssuers: [ISSUER],
        expectedAudience: AUDIENCE,
        key: publicKey,
        clockToleranceSeconds: 301,
      }),
    ).toThrow(RangeError);
    expect(() =>
      createCaepRevocationReceiver({
        trustedIssuers: [ISSUER],
        expectedAudience: AUDIENCE,
        key: publicKey,
        maxEntries: 0,
      }),
    ).toThrow(TypeError);
  });

  it('satisfies OperatorList contract and revokes grants & agent DIDs across CAEP event & subject formats', async () => {
    const { privateKey, publicKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
    let nowMs = 1_750_000_000_000;
    const receiver = new CaepRevocationReceiver({
      trustedIssuers: [ISSUER],
      expectedAudience: AUDIENCE,
      key: publicKey,
      now: () => nowMs,
      revocationTtlMs: 60_000,
    });
    expect(() => assertOperatorList(receiver)).not.toThrow();

    // Clean initially
    expect(await receiver.isDenied({ grantId: 'urn:uuid:grant-1', agentDid: 'did:key:z6MkA' })).toBe(false);

    // 1. token-revoked with jwt_id subject
    const set1 = await signSet(privateKey, {
      iss: ISSUER,
      aud: AUDIENCE,
      jti: 'set-1',
      iat: Math.floor(nowMs / 1000),
      events: {
        [CAEP_EVENT_TYPES.TOKEN_REVOKED]: {
          subject: { format: 'jwt_id', iss: ISSUER, jti: 'urn:uuid:grant-1' },
          event_timestamp: Math.floor(nowMs / 1000) - 5,
          reason_admin: { en: 'Compromised credential' },
        },
      },
    });
    const res1 = await receiver.ingestSet(set1);
    expect(res1).toEqual({
      accepted: true,
      duplicate: false,
      issuer: ISSUER,
      jti: 'set-1',
      revokedGrantIds: ['urn:uuid:grant-1'],
      revokedAgentDids: [],
      ignoredEvents: [],
    });
    expect(await receiver.isDenied({ grantId: 'urn:uuid:grant-1', agentDid: 'did:key:z6MkOther' })).toBe(true);
    expect(receiver.getRevocationRecord({ grantId: 'urn:uuid:grant-1', agentDid: 'did:key:z6MkOther' })?.reason).toBe(
      'Compromised credential',
    );

    // Duplicate jti is idempotently ignored
    const dup = await receiver.ingestSet(set1);
    expect(dup.duplicate).toBe(true);
    expect(dup.revokedGrantIds).toEqual([]);

    // 2. session-revoked with DID subject + application/secevent+jwt media type + aud array
    const set2 = await signSet(
      privateKey,
      {
        iss: ISSUER,
        aud: ['https://other.example', AUDIENCE],
        jti: 'set-2',
        iat: Math.floor(nowMs / 1000),
        events: {
          [CAEP_EVENT_TYPES.SESSION_REVOKED]: {
            subject: { format: 'did', url: 'did:web:compromised-agent.example' },
            reason_user: 'Operator terminated session',
          },
        },
      },
      { typ: 'application/secevent+jwt' },
    );
    const res2 = await receiver.ingestSet(set2);
    expect(res2.revokedAgentDids).toEqual(['did:web:compromised-agent.example']);
    expect(await receiver.isDenied({ grantId: 'urn:uuid:fresh-grant', agentDid: 'did:web:compromised-agent.example' })).toBe(true);
    expect(receiver.getRevocationRecord({ grantId: 'urn:uuid:fresh-grant', agentDid: 'did:web:compromised-agent.example' })?.reason).toBe(
      'Operator terminated session',
    );

    // 3. credential-change: create/update ignored, revoke/delete enforced; plus complex/uri/opaque/sub/fallback subjects
    const set3 = await signSet(privateKey, {
      iss: ISSUER,
      aud: AUDIENCE,
      jti: 'set-3',
      iat: Math.floor(nowMs / 1000),
      sub_id: { format: 'uri', uri: 'urn:uuid:grant-uri' },
      sub: 'did:key:z6MkSubDid',
      events: {
        [CAEP_EVENT_TYPES.CREDENTIAL_CHANGE]: {
          change_type: 'revoke',
          subject: {
            format: 'complex',
            grant: { format: 'opaque', id: 'grant-opaque' },
            agent: { format: 'opaque', id: 'did:key:z6MkOpaqueDid' },
            uriDid: { format: 'uri', uri: 'did:key:z6MkUriDid' },
            altDid: { format: 'did', did: 'did:key:z6MkAltDid' },
            fallback: { jti: 'grant-fallback', grant_id: 'grant-id-field', agent_did: 'did:key:z6MkFallbackDid' },
          },
          reason_admin: 'Key rotated out',
        },
        'https://schemas.openid.net/secevent/caep/event-type/assurance-level-change': {
          current_level: 'nist-aal1',
        },
      },
    });
    const res3 = await receiver.ingestSet(set3);
    expect(new Set(res3.revokedGrantIds)).toEqual(new Set(['urn:uuid:grant-uri', 'grant-opaque', 'grant-fallback', 'grant-id-field']));
    expect(new Set(res3.revokedAgentDids)).toEqual(
      new Set(['did:key:z6MkSubDid', 'did:key:z6MkOpaqueDid', 'did:key:z6MkUriDid', 'did:key:z6MkAltDid', 'did:key:z6MkFallbackDid']),
    );
    expect(res3.ignoredEvents).toEqual(['https://schemas.openid.net/secevent/caep/event-type/assurance-level-change']);

    // Non-revoking credential-change (change_type: 'update') is ignored
    const set4 = await signSet(privateKey, {
      iss: ISSUER,
      aud: AUDIENCE,
      jti: 'set-4',
      iat: Math.floor(nowMs / 1000),
      sub: 'grant-not-revoked',
      events: {
        [CAEP_EVENT_TYPES.CREDENTIAL_CHANGE]: { change_type: 'update' },
      },
    });
    const res4 = await receiver.ingestSet(set4);
    expect(res4.ignoredEvents).toEqual([CAEP_EVENT_TYPES.CREDENTIAL_CHANGE]);
    expect(await receiver.isDenied({ grantId: 'grant-not-revoked', agentDid: 'did:key:z6MkClean' })).toBe(false);

    // Revocations expire after revocationTtlMs
    nowMs += 61_000;
    expect(await receiver.isDenied({ grantId: 'urn:uuid:grant-1', agentDid: 'did:key:z6MkOther' })).toBe(false);
  });

  it('supports key resolver functions, custom verifySignature, and extraRevocationEventTypes', async () => {
    const { privateKey, publicKey } = await generateKeyPair('ES256');
    const nowMs = 1_750_000_000_000;
    const customEvent = 'https://corp.example/events/agent-quarantined';
    const resolverReceiver = createCaepRevocationReceiver({
      trustedIssuers: [ISSUER],
      expectedAudience: AUDIENCE,
      key: async () => publicKey,
      extraRevocationEventTypes: [customEvent],
      now: () => nowMs,
    });

    const token = await signSet(
      privateKey,
      {
        iss: ISSUER,
        aud: AUDIENCE,
        jti: 'set-es256',
        iat: Math.floor(nowMs / 1000),
        exp: Math.floor(nowMs / 1000) + 600,
        sub: 'grant-es256',
        events: { [customEvent]: {} },
      },
      { alg: 'ES256', kid: 'k1' },
    );
    const res = await resolverReceiver.ingestSet(token);
    expect(res.revokedGrantIds).toEqual(['grant-es256']);
    expect(await resolverReceiver.isDenied({ grantId: 'grant-es256', agentDid: 'did:key:z6MkX' })).toBe(true);

    // Custom verifySignature seam: accept & reject (incl. throwing verifier)
    const customAllow = createCaepRevocationReceiver({
      trustedIssuers: [ISSUER],
      expectedAudience: AUDIENCE,
      verifySignature: async () => true,
      now: () => nowMs,
    });
    expect((await customAllow.ingestSet(token)).accepted).toBe(true);

    const customThrow = createCaepRevocationReceiver({
      trustedIssuers: [ISSUER],
      expectedAudience: AUDIENCE,
      verifySignature: async () => {
        throw new Error('kms unreachable');
      },
      now: () => nowMs,
    });
    await expect(customThrow.ingestSet(token)).rejects.toMatchObject({ code: 'invalid_proof' });
  });

  it('rejects malformed, wrong-typ, wrong-alg, bad-signature, untrusted-iss, bad-aud, future/stale/expired SETs', async () => {
    const { privateKey, publicKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
    const other = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
    const nowMs = 1_750_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const receiver = createCaepRevocationReceiver({
      trustedIssuers: [ISSUER],
      expectedAudience: AUDIENCE,
      key: publicKey,
      now: () => nowMs,
      maxTokenAgeSeconds: 300,
    });

    const basePayload = {
      iss: ISSUER,
      aud: AUDIENCE,
      jti: 'j1',
      iat: nowSec,
      events: { [CAEP_EVENT_TYPES.TOKEN_REVOKED]: {} },
    };

    await expect(receiver.ingestSet('')).rejects.toMatchObject({ code: 'delegation_malformed' });
    await expect(receiver.ingestSet('not.a.jwt.with.four')).rejects.toMatchObject({ code: 'delegation_malformed' });

    const wrongTyp = await signSet(privateKey, basePayload, { typ: 'JWT' });
    await expect(receiver.ingestSet(wrongTyp)).rejects.toMatchObject({ code: 'delegation_malformed' });

    const wrongAlgReceiver = createCaepRevocationReceiver({
      trustedIssuers: [ISSUER],
      expectedAudience: AUDIENCE,
      key: publicKey,
      allowedAlgorithms: ['ES256'],
      now: () => nowMs,
    });
    const eddsaToken = await signSet(privateKey, basePayload);
    await expect(wrongAlgReceiver.ingestSet(eddsaToken)).rejects.toMatchObject({ code: 'invalid_proof' });

    const wrongKey = await signSet(other.privateKey, basePayload);
    await expect(receiver.ingestSet(wrongKey)).rejects.toMatchObject({ code: 'invalid_proof' });

    const wrongIss = await signSet(privateKey, { ...basePayload, iss: 'https://evil.example' });
    await expect(receiver.ingestSet(wrongIss)).rejects.toMatchObject({ code: 'untrusted_issuer' });

    const wrongAud = await signSet(privateKey, { ...basePayload, aud: 'https://other.example' });
    await expect(receiver.ingestSet(wrongAud)).rejects.toMatchObject({ code: 'delegation_invalid' });

    const missingJti = await signSet(privateKey, { ...basePayload, jti: '  ' });
    await expect(receiver.ingestSet(missingJti)).rejects.toMatchObject({ code: 'delegation_malformed' });

    const badIat = await signSet(privateKey, { ...basePayload, iat: 'now' });
    await expect(receiver.ingestSet(badIat)).rejects.toMatchObject({ code: 'delegation_malformed' });

    const futureIat = await signSet(privateKey, { ...basePayload, iat: nowSec + 120 });
    await expect(receiver.ingestSet(futureIat)).rejects.toMatchObject({ code: 'delegation_not_yet_valid' });

    const staleIat = await signSet(privateKey, { ...basePayload, iat: nowSec - 600 });
    await expect(receiver.ingestSet(staleIat)).rejects.toMatchObject({ code: 'delegation_expired' });

    const badExp = await signSet(privateKey, { ...basePayload, exp: 'soon' });
    await expect(receiver.ingestSet(badExp)).rejects.toMatchObject({ code: 'delegation_malformed' });

    const expiredExp = await signSet(privateKey, { ...basePayload, exp: nowSec - 60 });
    await expect(receiver.ingestSet(expiredExp)).rejects.toMatchObject({ code: 'delegation_expired' });

    const emptyEvents = await signSet(privateKey, { ...basePayload, events: {} });
    await expect(receiver.ingestSet(emptyEvents)).rejects.toMatchObject({ code: 'delegation_malformed' });

    const badEventPayload = await signSet(privateKey, {
      ...basePayload,
      events: { [CAEP_EVENT_TYPES.TOKEN_REVOKED]: 'invalid' },
    });
    await expect(receiver.ingestSet(badEventPayload)).rejects.toMatchObject({ code: 'delegation_malformed' });
  });

  it('fails closed on capacity overflow and push-stream staleness (maxSilenceMs + heartbeat)', async () => {
    const { privateKey, publicKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
    let nowMs = 1_750_000_000_000;
    const receiver = createCaepRevocationReceiver({
      trustedIssuers: [ISSUER],
      expectedAudience: AUDIENCE,
      key: publicKey,
      maxEntries: 1,
      maxSilenceMs: 10_000,
      now: () => nowMs,
    });

    // Capacity overflow on grants and agents never evicts active revocations
    const t1 = await signSet(privateKey, {
      iss: ISSUER,
      aud: AUDIENCE,
      jti: 'cap-1',
      iat: Math.floor(nowMs / 1000),
      events: {
        [CAEP_EVENT_TYPES.TOKEN_REVOKED]: {
          subject: { format: 'complex', a: { format: 'jwt_id', jti: 'g-1' }, b: { format: 'did', url: 'did:key:z6Mk1' } },
        },
      },
    });
    await receiver.ingestSet(t1);

    const t2 = await signSet(privateKey, {
      iss: ISSUER,
      aud: AUDIENCE,
      jti: 'cap-2',
      iat: Math.floor(nowMs / 1000),
      events: {
        [CAEP_EVENT_TYPES.TOKEN_REVOKED]: { subject: { format: 'jwt_id', jti: 'g-2' } },
      },
    });
    await expect(receiver.ingestSet(t2)).rejects.toMatchObject({ code: 'status_unavailable' });

    const t3 = await signSet(privateKey, {
      iss: ISSUER,
      aud: AUDIENCE,
      jti: 'cap-3',
      iat: Math.floor(nowMs / 1000),
      events: {
        [CAEP_EVENT_TYPES.SESSION_REVOKED]: { subject: { format: 'did', url: 'did:key:z6Mk2' } },
      },
    });
    await expect(receiver.ingestSet(t3)).rejects.toMatchObject({ code: 'status_unavailable' });
    expect(await receiver.isDenied({ grantId: 'g-1', agentDid: 'did:key:z6MkOther' })).toBe(true);

    // Staleness triggers fail-closed RefusalError('status_unavailable') until heartbeat resets it
    nowMs += 15_000;
    await expect(receiver.isDenied({ grantId: 'g-clean', agentDid: 'did:key:z6MkClean' })).rejects.toBeInstanceOf(RefusalError);
    await expect(receiver.isDenied({ grantId: 'g-clean', agentDid: 'did:key:z6MkClean' })).rejects.toMatchObject({
      code: 'status_unavailable',
    });

    receiver.recordHeartbeat();
    expect(await receiver.isDenied({ grantId: 'g-clean', agentDid: 'did:key:z6MkClean' })).toBe(false);

    // Broken clock fails closed on heartbeat and ingestSet
    const brokenClock = createCaepRevocationReceiver({
      trustedIssuers: [ISSUER],
      expectedAudience: AUDIENCE,
      verifySignature: async () => true,
      now: () => Number.NaN,
    });
    expect(() => brokenClock.recordHeartbeat()).toThrow(RefusalError);
    await expect(brokenClock.ingestSet(t1)).rejects.toMatchObject({ code: 'status_unavailable' });
  });
});
