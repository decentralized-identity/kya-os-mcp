/**
 * The delegation gate of a server that lists wallets, as an agent meets it with no grant: the answer
 * names the server and its wallets, and for an agent whose proof the call carries it holds the grant
 * request the server signed for it. Every result is the one the client receives.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { serverAt, SHOP } from '../../delegation/__tests__/helpers/grant-requests.js';
import { createCallRecordSender, type CallRecordSenderOptions } from '../../delegation/call-record-sender.js';
import { callRecordSink } from '../../delegation/call-record-tap.js';
import { readGrantRequest, verifyGrantRequestSignature } from '../../delegation/grant-request.js';
import { generateRequestProof, type GenerateRequestProofInput } from '../../delegation/holder-binding.js';
import type { DIDDocument, DIDResolver } from '../../delegation/vc-verifier.types.js';
import { logger } from '../../logging/index.js';
import type { AgentIdentity } from '../../providers/base.js';
import type { NeedsAuthorizationError } from '../../types/protocol.js';
import { didKeyFragment, generateDidKeyFromBase64 } from '../../utils/did-helpers.js';
import { createKyaOsMiddleware, type KyaOsConfig, type KyaOsDelegationConfig } from '../with-kya-os.js';
import type { DelegationGateConfig } from '../with-kya-os.challenge.js';
import { documentOf } from '../../__tests__/utils/did-documents.js';
import { crypto, served } from './helpers/received-proof.js';

const WALLET = 'did:web:wallet.example';
const CONSENT = 'https://shop.example/consent';
const TOOL = 'save_note';

let server: AgentIdentity;
let document: DIDDocument;
let agent: AgentIdentity;

const keyed = async (): Promise<AgentIdentity> => {
  const keys = await crypto.generateKeyPair();
  const did = generateDidKeyFromBase64(keys.publicKey);
  return { did, kid: `${did}#${didKeyFragment(did)}`, type: 'development', createdAt: '', ...keys };
};

beforeAll(async () => {
  ({ key: server, document } = await serverAt());
  agent = await keyed();
});

let warn: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
  warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
});
afterEach(() => vi.restoreAllMocks());
/** The operator's log lines about grant requests. */
const told = (): string[] => warn.mock.calls.map(([line]: unknown[]) => String(line)).filter((line: string) => line.includes('grant request'));

const WALLET_DOCUMENT = documentOf(
  {
    service: [{
      id: '#grant-requests', type: 'KyaOsGrantRequests',
      serviceEndpoint: { requests: 'https://wallet.example/agent-requests', sheet: 'https://wallet.example/approve/' },
    }],
  },
  WALLET,
);

interface Setup {
  readonly identity?: KyaOsConfig['identity'];
  readonly delegation?: KyaOsDelegationConfig;
  readonly config?: Partial<KyaOsConfig>;
  readonly tool?: Partial<DelegationGateConfig>;
  readonly walletDocument?: DIDDocument | null;
}

/** A server that lists {@link WALLET}, with no setting beside it, and has one tool that needs `notes:write`. */
async function shop({ identity = server, delegation, config, tool, walletDocument = WALLET_DOCUMENT }: Setup = {}) {
  const didResolver: DIDResolver = { resolve: async (did) => (did === WALLET ? walletDocument : null) };
  const kyaos = await served(createKyaOsMiddleware(
    {
      identity,
      session: { sessionTtlMinutes: 60 },
      ...config,
      delegation: delegation ?? { trustedRootWallets: [WALLET], didResolver },
    },
    crypto,
  ));
  const handler = kyaos.wrapWithDelegation(
    TOOL,
    { scopeId: 'notes:write', consentUrl: CONSENT, ...tool },
    async () => ({ content: [{ type: 'text', text: 'ran' }] }),
  );
  const call = async (args: Record<string, unknown> = {}, holderProof?: unknown) => {
    const result = await handler(args, undefined, holderProof === undefined ? undefined : { requestMeta: { 'org.kya-os/holder-proof': holderProof } });
    return { answer: JSON.parse(result.content[0]!.text) as NeedsAuthorizationError };
  };
  return { call };
}

/** A proof the agent makes of a call of the tool with `note: 1`, changed as a case asks. */
const proof = (changed: Partial<GenerateRequestProofInput> = {}) =>
  generateRequestProof({ identity: agent, crypto, toolName: TOOL, args: { note: 1 }, audience: SHOP, ...changed });

describe("a needs_authorization answer of a server that lists wallets", () => {
  it('holds a request the server signed, for the agent whose proof the call carries and the scope the tool needs', async () => {
    const { call } = await shop();
    const { answer } = await call({ note: 1 }, await proof());

    expect(answer).toMatchObject({ error: 'needs_authorization', audience: SHOP, wallets: [WALLET], scopes: ['notes:write'] });
    expect(readGrantRequest(answer.signedRequest)).toMatchObject({
      iss: SHOP, aud: [WALLET], sub: agent.did, scopes: ['notes:write'], maxGrantSeconds: 2_592_000, assurance: [], rules: 'kya-person-grant-1',
    });
    expect(await verifyGrantRequestSignature(answer.signedRequest, { didResolver: { resolve: async () => document } })).toEqual({ valid: true });
    expect(answer.authorizationUrl).toBe(`${CONSENT}#request=${answer.signedRequest}`);
  });

  it('keeps the signed grant request unchanged even when reporting is configured', async () => {
    const didResolver: DIDResolver = { resolve: async (did) => (did === WALLET ? WALLET_DOCUMENT : null) };
    const sink = { record: () => undefined, stopped: () => undefined };
    const without = await (await shop()).call({ note: 1 }, await proof());
    const withSink = await (await shop({ delegation: { trustedRootWallets: [WALLET], didResolver, callRecords: callRecordSink(sink) } })).call({ note: 1 }, await proof());
    expect(readGrantRequest(without.answer.signedRequest)).not.toHaveProperty('records');
    expect(readGrantRequest(withSink.answer.signedRequest)).not.toHaveProperty('records');
  });

  it.each(['did:web:localhost%3A4444', 'did:web:127.0.0.1', 'did:web:10.0.0.5'])('states none of a server at %s, whose records no wallet could check', async (did) => {
    const { key: local } = await serverAt(did);
    const didResolver: DIDResolver = { resolve: async (asked) => (asked === WALLET ? WALLET_DOCUMENT : null) };
    const { call } = await shop({ identity: local, delegation: { trustedRootWallets: [WALLET], didResolver, callRecords: createCallRecordSender() } });
    const { answer } = await call({ note: 1 }, await proof({ audience: did }));
    expect(readGrantRequest(answer.signedRequest)).toMatchObject({ iss: did });
    expect(readGrantRequest(answer.signedRequest)).not.toHaveProperty('records');
  });

  it('refuses a sink that is no sink as the middleware is made', async () => {
    const didResolver: DIDResolver = { resolve: async () => null };
    await expect(shop({ delegation: { trustedRootWallets: [WALLET], didResolver, callRecords: { record: () => undefined } as never } })).rejects.toThrow(/createCallRecordSender/);
  });

  describe('of a server that signs with a CryptoKey, from which no record key can be derived', () => {
    /** The server's identity, its private key a handle that gives no key bytes. */
    const handled = async (): Promise<KyaOsConfig['identity']> => {
      const { privateKey } = (await globalThis.crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])) as CryptoKeyPair;
      return { ...server, privateKey };
    };
    const didResolver: DIDResolver = { resolve: async (did) => (did === WALLET ? WALLET_DOCUMENT : null) };
    const sending = (options: CallRecordSenderOptions): KyaOsDelegationConfig => ({ trustedRootWallets: [WALLET], didResolver, callRecords: createCallRecordSender(options) });

    it('is never made where its sender has no secret: the middleware is refused, and says what to give', async () => {
      const made = shop({ identity: await handled(), delegation: sending({}) });
      await expect(made).rejects.toThrow(TypeError);
      await expect(made).rejects.toThrow(/createCallRecordSender\(\{ secret \}\).*32/);
    });

    it('keeps the request compatible when the sender has a secret', async () => {
      const { call } = await shop({ identity: await handled(), delegation: sending({ secret: new Uint8Array(32).fill(7) }) });
      const { answer } = await call({ note: 1 }, await proof());
      expect(readGrantRequest(answer.signedRequest)).toMatchObject({ iss: SHOP });
      expect(readGrantRequest(answer.signedRequest)).not.toHaveProperty('records');
    });
  });

  it('names the server to an agent that calls bare, and signs nothing for it', async () => {
    const { call } = await shop();
    const { answer } = await call({ note: 1 });
    expect(answer).toMatchObject({ audience: SHOP, wallets: [WALLET], authorizationUrl: CONSENT });
    expect(answer).not.toHaveProperty('signedRequest');
  });

  it.each<[string, () => Promise<unknown>]>([
    ['another tool', () => proof({ toolName: 'delete_note' })],
    ['other arguments', () => proof({ args: { note: 2 } })],
    ['another server', () => proof({ audience: 'did:web:other.example' })],
    ["another agent's DID", async () => {
      const made = await proof();
      return { ...made, meta: { ...made.meta, did: (await keyed()).did } };
    }],
    ['nothing', async () => 'no proof'],
  ])('signs nothing for a proof of %s', async (_what, made) => {
    const { call } = await shop();
    const { answer } = await call({ note: 1 }, await made());
    expect(answer).toMatchObject({ error: 'needs_authorization', audience: SHOP });
    expect(answer).not.toHaveProperty('signedRequest');
  });

  it('signs once for one proof', async () => {
    const { call } = await shop();
    const made = await proof();
    expect((await call({ note: 1 }, made)).answer).toHaveProperty('signedRequest');
    expect((await call({ note: 1 }, made)).answer).not.toHaveProperty('signedRequest');
  });

  it.each(['off', 'warn', 'enforce'] as const)('is signed whatever holderBinding says, here "%s", since a listed wallet\'s grant needs its agent\'s proof under each', async (holderBinding) => {
    const { call } = await shop({ delegation: { trustedRootWallets: [WALLET], holderBinding } });
    expect((await call({ note: 1 }, await proof())).answer).toHaveProperty('signedRequest');
    expect(told()).toEqual([]);
  });

  it('signs the terms the tool sets', async () => {
    const terms = { maxGrantSeconds: 3600, assurance: ['passkey:webauthn'], returnTo: 'https://shop.example/done' };
    const { call } = await shop({ tool: terms });
    expect(readGrantRequest((await call({ note: 1 }, await proof())).answer.signedRequest)).toMatchObject(terms);
  });

  it('takes a returnTo as its author spells it, and signs the one spelling the format has', async () => {
    const { call } = await shop({ tool: { returnTo: 'https://Shop.example' } });
    expect(readGrantRequest((await call({ note: 1 }, await proof())).answer.signedRequest)?.returnTo).toBe('https://shop.example/');
  });

  it('hands formatChallenge the request', async () => {
    const seen: NeedsAuthorizationError[] = [];
    const { call } = await shop({
      tool: {
        formatChallenge: (challenge) => {
          seen.push(challenge);
          return [{ type: 'text', text: '{}' }];
        },
      },
    });
    await call({ note: 1 }, await proof());
    expect(readGrantRequest(seen[0]!.signedRequest)?.sub).toBe(agent.did);
  });

  it('is what it was for a server that lists no wallet', async () => {
    const { call } = await shop({ delegation: { trustedRootIssuers: [agent.did], holderBinding: 'enforce' } });
    const { answer } = await call({ note: 1 }, await proof());
    expect(Object.keys(answer).sort()).toEqual(['authorizationUrl', 'error', 'expiresAt', 'message', 'resumeToken', 'scopes']);
    expect(answer.authorizationUrl).toBe(CONSENT);
  });
});

describe('a server that lists wallets and cannot sign a request', () => {
  it('is told once at its start that a DID with no host signs none', async () => {
    const identity = await keyed();
    const { call } = await shop({ identity });
    expect(told()).toEqual([expect.stringMatching(/did:web or a did:webvh/)]);
    const { answer } = await call({ note: 1 }, await proof({ audience: identity.did }));
    expect(answer).not.toHaveProperty('signedRequest');
    expect(answer).not.toHaveProperty('audience');
  });

  it('asks for the scope a tool has by default, its name and execute', async () => {
    const { call } = await shop({ tool: { scopeId: `${TOOL}:execute` } });
    const { answer } = await call({ note: 1 }, await proof());
    expect(readGrantRequest(answer.signedRequest)).toMatchObject({ scopes: ['save_note:execute'] });
    expect(told()).toEqual([]);
  });

  it('is told, as it wraps the tool, of a scope a person cannot be asked for', async () => {
    const { call } = await shop({ tool: { scopeId: 'notes:*' } });
    expect(told()).toEqual([expect.stringMatching(/save_note.*notes:\*/)]);
    const { answer } = await call({ note: 1 }, await proof());
    expect(answer).toMatchObject({ audience: SHOP, scopes: ['notes:*'] });
    expect(answer).not.toHaveProperty('signedRequest');
    expect(told()).toHaveLength(1);
  });

  it('says nothing where it can, or where no wallet is listed', async () => {
    await shop();
    await shop({ identity: await keyed(), delegation: { trustedRootIssuers: [SHOP] } });
    expect(told()).toEqual([]);
  });

  it.each<[string, Partial<DelegationGateConfig>, RegExp]>([
    ['a return to another host', { returnTo: 'https://other.example/' }, /returnTo/],
    ['a grant of no time', { maxGrantSeconds: 0 }, /maxGrantSeconds/],
    ['an assurance that is no word', { assurance: ['Passkey'] }, /assurance/],
  ])('refuses to wrap a tool with %s', async (_what, tool, member) => {
    await expect(shop({ tool })).rejects.toThrow(TypeError);
    await expect(shop({ tool })).rejects.toThrow(member);
  });

  it('refuses to wrap a tool with terms no wallet will read', async () => {
    const setup: Setup = { delegation: { trustedRootIssuers: [SHOP] }, tool: { maxGrantSeconds: 60 } };
    await expect(shop(setup)).rejects.toThrow(/trustedRootWallets/);
  });
});

describe('a tool with no consentUrl', () => {
  it("links to the first wallet's sheet, with the request or without one", async () => {
    const { call } = await shop({ tool: { consentUrl: undefined } });
    const { answer } = await call({ note: 1 }, await proof());
    expect(answer.authorizationUrl).toBe(`https://wallet.example/approve/#request=${answer.signedRequest}`);
    expect((await call({ note: 1 })).answer.authorizationUrl).toBe('https://wallet.example/approve/');
  });

  it.each<[string, DIDDocument | null]>([
    ['cannot be read', null],
    ['names no sheet', documentOf({}, WALLET)],
  ])("links to the wallet's host where its DID document %s", async (_what, walletDocument) => {
    const { call } = await shop({ tool: { consentUrl: undefined }, walletDocument });
    const { answer } = await call({ note: 1 }, await proof());
    expect(answer).toHaveProperty('signedRequest');
    expect(answer.authorizationUrl).toBe(`https://wallet.example/#request=${answer.signedRequest}`);
    expect(told()).toEqual([expect.stringMatching(/did:web:wallet\.example/)]);
  });

  it('is refused where no wallet is listed, or the first names no host', async () => {
    await expect(shop({ tool: { consentUrl: undefined }, delegation: { trustedRootIssuers: [SHOP] } })).rejects.toThrow(/consentUrl/);
    await expect(shop({ tool: { consentUrl: undefined }, delegation: { trustedRootWallets: [agent.did] } })).rejects.toThrow(/consentUrl/);
  });
});

describe('a server whose list of wallets is empty', () => {
  const delegation: KyaOsDelegationConfig = { trustedRootWallets: [] };
  /** The operator's log lines that name the list. */
  const named = (): string[] => warn.mock.calls.map(([line]: unknown[]) => String(line)).filter((line: string) => line.includes('trustedRootWallets'));

  it('is told so once, at its start, and answers a call as a server that lists none', async () => {
    const { call } = await shop({ delegation });
    const line = "[kya-os] delegation.trustedRootWallets lists no wallet, so no person's grant can be taken through one";
    expect(named()).toEqual([line]);
    const { answer } = await call({ note: 1 }, await proof());
    expect(Object.keys(answer).sort()).toEqual(['authorizationUrl', 'error', 'expiresAt', 'message', 'resumeToken', 'scopes']);
    expect(answer.authorizationUrl).toBe(CONSENT);
    expect(named()).toEqual([line]);
  });

  it('is told so where a tool has no consentUrl, as the tool is wrapped', async () => {
    const refused = shop({ delegation, tool: { consentUrl: undefined } });
    await expect(refused).rejects.toThrow(
      new TypeError(
        `[kya-os] wrapWithDelegation("save_note"): delegation.trustedRootWallets lists no wallet, so no person's grant can be taken through one ` +
          'and no address stands in for consentUrl. List a wallet, or set consentUrl',
      ),
    );
    await expect(refused).rejects.toBeInstanceOf(TypeError);
  });

  it("is told so where a tool sets a term of a person's grant, as the tool is wrapped", async () => {
    await expect(shop({ delegation, tool: { maxGrantSeconds: 60 } })).rejects.toThrow(
      `[kya-os] wrapWithDelegation("save_note"): maxGrantSeconds says what a person's wallet is asked, and delegation.trustedRootWallets lists no wallet`,
    );
  });
});

it('a server with no list of wallets is told what a tool with no consentUrl, or with a term, needs', async () => {
  const delegation: KyaOsDelegationConfig = { trustedRootIssuers: [SHOP] };
  await expect(shop({ delegation, tool: { consentUrl: undefined } })).rejects.toThrow(
    '[kya-os] wrapWithDelegation("save_note"): consentUrl may be left out only where the first of delegation.trustedRootWallets is a did:web or a did:webvh, whose address stands in for it',
  );
  await expect(shop({ delegation, tool: { maxGrantSeconds: 60 } })).rejects.toThrow(
    `[kya-os] wrapWithDelegation("save_note"): maxGrantSeconds says what a person's wallet is asked, and needs delegation.trustedRootWallets`,
  );
});
