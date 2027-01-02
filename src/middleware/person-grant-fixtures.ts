/** Ephemeral inputs for one run. Keys, documents and lists never cross the run boundary. */
import { signStatusListCredential } from "../card/status-list-proof.js";
import { ed25519SignRaw } from "../card/proof/canonical.js";
import { base64urlEncodeFromBytes } from "../utils/base64.js";
import { generateRequestProof } from "../delegation/holder-binding.js";
import { completeVCJWT, createUnsignedVCJWT } from "../delegation/utils.js";
import type { CryptoProvider } from "../providers/base.js";
import { wrapDelegationAsVC, type CredentialStatus, type DelegationRecord, type DetachedProof } from "../types/protocol.js";
import { generateDidKeyFromBase64, didKeyFragment } from "../utils/did-helpers.js";
import { ADDRESS_PINNING } from "../utils/fetch-port.js";
import type { DIDDocument, DIDResolver, StatusListResolver, VerificationMethod } from "../delegation/vc-verifier.types.js";
import type { DelegationCredentialVerifier } from "../delegation/vc-verifier.js";
import type { PrivateNetworkTransport } from "../utils/private-network-rule.js";
import { createStatusListReaders } from "../delegation/status-list-reader.js";
import { WebvhVersionsSeen } from "../delegation/did-webvh-seen.js";

/** The top-level domain no one can register or resolve (RFC 6761), on which every DID of a probe is. */
const PROBE_TLD = "probe.invalid";

/** Whether `did` is one a probe made, or one that could be mistaken for it: a did:web on the reserved domain. */
const isProbeDid = (did: string): boolean => did.startsWith("did:web:") && did.endsWith(`.${PROBE_TLD}`) || did.endsWith(`:${PROBE_TLD}`);

export const WALLET = `did:web:wallet.${PROBE_TLD}`;
const OTHER_WALLET = `did:web:other-wallet.${PROBE_TLD}`;
const PERSON = `did:web:person.${PROBE_TLD}`;
export const LIST = `https://lists.wallet.${PROBE_TLD}/status/1`;
const OTHER_LIST = `https://lists.wallet.${PROBE_TLD}/status/unserved`;
const REVOKED_INDEX = 7;
const CLEAR_INDEX = 3;
const OTHER_SERVER = `did:web:another-server.${PROBE_TLD}`;
export const TOOL = `run.${PROBE_TLD}`;
/** A 16 KiB bitstring with entry 7 set, as GZIP, as a list holds one: nothing secret, and the same for every run. */
const ENCODED_LIST = "uH4sIAAAAAAACE-3BIQEAAAACIP1_2hkWoAEAAAAAAAAAAAAAAAAAAADeBjn7xTYAQAAA";

const text = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");
const entryOn = (list: string, index: number): CredentialStatus => ({
  id: `${list}#${index}`,
  type: "BitstringStatusListEntry",
  statusPurpose: "revocation",
  statusListIndex: String(index),
  statusListCredential: list,
});

interface Party {
  readonly did: string;
  readonly kid: string;
  readonly publicKey: string;
  readonly privateKey: string;
}
async function partyAt(crypto: CryptoProvider, did: string, fragment: string): Promise<Party> {
  const { publicKey, privateKey } = await crypto.generateKeyPair();
  return { did, kid: `${did}#${fragment}`, publicKey, privateKey };
}
const publicJwk = (party: Party): { kty: "OKP"; crv: "Ed25519"; x: string } => ({
  kty: "OKP", crv: "Ed25519", x: Buffer.from(party.publicKey, "base64").toString("base64url"),
});
const methodOf = (party: Party, type = "JsonWebKey2020"): VerificationMethod => ({
  id: party.kid, type, controller: party.did, publicKeyJwk: publicJwk(party),
});

/** What a case changes of the good grant: the members it breaks, and nothing else. */
export interface Defect {
  readonly name: string;
  readonly rule: "note" | "bounds" | "proof" | "status";
  readonly expected: readonly string[];
  readonly bounds?: (constraints: DelegationRecord["constraints"]) => void;
  /** Change the note's payload or what signs it. */
  readonly note?: (note: Record<string, unknown>) => void;
  readonly noteSigner?: "other";
  readonly noNote?: true;
  readonly noteText?: string;
  /** The wallet whose note it is. */
  readonly noteWallet?: "other";
  /** The list the person's document names as the list signer. */
  readonly listSigner?: "other";
  readonly entry?: "revoked" | "unserved" | "none";
  readonly listSignedBy?: "other";
  /** What is wrong with the proof. */
  readonly proof?: "none" | "tool" | "audience" | "agent" | "twice";
}

/** The refusal of the good grant presented once, which each case is compared with. */
const UNTRUSTED = ["untrusted_root"];
export const DEFECTS: readonly Defect[] = [
  { name: "no entry note", rule: "note", expected: UNTRUSTED, noNote: true },
  { name: "an entry note that is not in the format", rule: "note", expected: UNTRUSTED, noteText: "not.an.entrynote" },
  { name: "a wallet the server does not list", rule: "note", expected: UNTRUSTED, noteWallet: "other" },
  { name: "a note naming another grant", rule: "note", expected: UNTRUSTED, note: (note) => (note["sub"] = "urn:uuid:00000000-0000-4000-8000-000000000000") },
  { name: "a note naming another issuer", rule: "note", expected: UNTRUSTED, note: (note) => (note["grantIssuer"] = OTHER_WALLET) },
  { name: "a note naming another JWT", rule: "note", expected: UNTRUSTED, note: (note) => (note["grantSha256"] = Buffer.alloc(32, 7).toString("base64url")) },
  { name: "a note naming another status entry", rule: "note", expected: UNTRUSTED, note: (note) => (note["credentialStatus"] = entryOn(`${LIST}0`, REVOKED_INDEX)) },
  { name: "a note its wallet's key did not sign", rule: "note", expected: UNTRUSTED, noteSigner: "other" },
  { name: "a person whose DID does not name the wallet as its list signer", rule: "note", expected: UNTRUSTED, listSigner: "other" },
  { name: "no audience", rule: "bounds", expected: UNTRUSTED, bounds: (c) => delete c.audience },
  { name: "an audience of another server", rule: "bounds", expected: ["chain_invalid"], bounds: (c) => (c.audience = OTHER_SERVER) },
  { name: "no end", rule: "bounds", expected: UNTRUSTED, bounds: (c) => delete c.notAfter },
  { name: "an end that has passed", rule: "bounds", expected: ["delegation_expired", "token_expired"], bounds: (c) => (c.notAfter = Math.floor(Date.now() / 1000) - 7200) },
  { name: "no holder proof", rule: "proof", expected: ["holder_binding_failed"], proof: "none" },
  { name: "a proof for another tool", rule: "proof", expected: ["holder_binding_failed"], proof: "tool" },
  { name: "a proof addressed to another server", rule: "proof", expected: ["holder_binding_failed"], proof: "audience" },
  { name: "a proof of another agent", rule: "proof", expected: ["holder_binding_failed"], proof: "agent" },
  { name: "a proof used twice", rule: "proof", expected: ["holder_binding_failed"], proof: "twice" },
  { name: "a revoked entry", rule: "status", expected: ["delegation_revoked"], entry: "revoked" },
  { name: "a list that cannot be read", rule: "status", expected: ["status_unavailable"], entry: "unserved" },
  { name: "a list another DID signed", rule: "status", expected: ["status_signer_untrusted"], listSignedBy: "other" },
  { name: "no status entry", rule: "status", expected: UNTRUSTED, entry: "none" },
];

export interface Probe {
  readonly grant: string;
  readonly note?: string;
  readonly proof?: DetachedProof;
  readonly kit: ProbeKit;
}

async function issue(crypto: CryptoProvider, { agent, person }: Parties, serverDid: string, defect?: Defect): Promise<Grant> {
  const nowSec = Math.floor(Date.now() / 1000);
  const entry = entryOn(defect?.entry === "unserved" ? OTHER_LIST : LIST, defect?.entry === "revoked" ? REVOKED_INDEX : CLEAR_INDEX);
  const id = globalThis.crypto.randomUUID();
  const vcId = `urn:uuid:${id}`;
  const record: DelegationRecord = {
    id: `del-${id}`,
    issuerDid: person.did,
    subjectDid: agent.did,
    vcId,
    constraints: { scopes: [`${TOOL}:execute`], notAfter: nowSec + 3600, audience: serverDid },
    signature: "",
    status: "active",
    createdAt: Date.now(),
  };
  defect?.bounds?.(record.constraints);
  const vc = wrapDelegationAsVC(record, defect?.entry === "none" ? {} : { credentialStatus: entry });
  const { signingInput } = createUnsignedVCJWT(vc, { keyId: person.kid });
  const signature = await crypto.sign(new TextEncoder().encode(signingInput), person.privateKey);
  const grant = completeVCJWT(signingInput, Buffer.from(signature).toString("base64url"));
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(grant));
  return { grant, sub: vcId, grantSha256: Buffer.from(digest).toString("base64url"), entry, iat: nowSec };
}

interface Grant {
  readonly grant: string;
  readonly sub: string;
  readonly grantSha256: string;
  readonly entry: CredentialStatus;
  readonly iat: number;
}

async function signNote(crypto: CryptoProvider, { wallet, otherWallet, person }: Parties, issued: Grant, defect?: Defect): Promise<string | undefined> {
  if (defect?.noNote || defect?.noteText !== undefined) return defect.noteText;
  const noteWallet = defect?.noteWallet === "other" ? otherWallet : wallet;
  const notePayload: Record<string, unknown> = {
    iss: noteWallet.did,
    sub: issued.sub,
    iat: issued.iat,
    grantIssuer: person.did,
    grantSha256: issued.grantSha256,
    credentialStatus: issued.entry,
  };
  defect?.note?.(notePayload);
  const noteInput = `${text({ alg: "EdDSA", typ: "kya-entry-note+jwt", kid: `${noteWallet.did}#entry-note` })}.${text(notePayload)}`;
  const noteSigner = defect?.noteSigner === "other" ? otherWallet : noteWallet;
  const noteSignature = await crypto.sign(new TextEncoder().encode(noteInput), noteSigner.privateKey);
  return `${noteInput}.${Buffer.from(noteSignature).toString("base64url")}`;
}
interface Parties {
  readonly agent: Party;
  readonly person: Party;
  readonly wallet: Party;
  readonly otherWallet: Party;
  readonly stranger: Party;
}
async function makeParties(crypto: CryptoProvider): Promise<Parties> {
  async function actor(): Promise<Party> {
    const keys = await crypto.generateKeyPair();
    const did = generateDidKeyFromBase64(keys.publicKey);
    return { did, kid: `${did}#${didKeyFragment(did)}`, ...keys };
  }
  const [person, wallet, otherWallet, agent, stranger] = await Promise.all([
    partyAt(crypto, PERSON, "key-1"), partyAt(crypto, WALLET, "entry-note"), partyAt(crypto, OTHER_WALLET, "entry-note"),
    actor(), actor(),
  ]);
  return { agent, person, wallet, otherWallet, stranger };
}

interface ProbeReaders {
  readonly verifier: DelegationCredentialVerifier;
  readonly didResolver: DIDResolver;
}

/**
 * How the host's own `statusListResolver` met the probe's list, which is served nowhere: it answered for it, or refused it, as a
 * reader of the lists it knows alone does. The control grant, presented first, decides. Unset where the host gave none.
 */
export interface CustomReader {
  met?: "answered" | "refused";
  /** What it threw, where it refused. */
  thrown?: unknown;
}

/** Ask the host's reader first, so one that clears every entry is found. Where it refused the probe's list, `probe` reads that list. */
function hostFirst(host: StatusListResolver, probe: StatusListResolver, custom: CustomReader): StatusListResolver {
  return {
    async checkStatus(status, context) {
      try {
        const revoked = await host.checkStatus(status, context);
        custom.met ??= "answered";
        return revoked;
      } catch (error) {
        if (custom.met === undefined) Object.assign(custom, { met: "refused", thrown: error });
        if (custom.met === "answered") throw error;
        return probe.checkStatus(status, context);
      }
    },
  };
}

export interface ProbeKit {
  readonly listFetch: PrivateNetworkTransport;
  /** One for the whole run. */
  readonly custom: CustomReader;
  readers(options: {
    didResolver: DIDResolver;
    statusListResolver?: StatusListResolver;
    useFixtureList: boolean;
    explicitSigners: boolean;
    development: boolean;
    dependencyTimeoutMs: number;
    verifierOver: (resolver: DIDResolver, statuses: StatusListResolver | undefined, kept: boolean) => DelegationCredentialVerifier;
  }): ProbeReaders;
}

function makeKit(parties: Parties, custom: CustomReader, listFetch: ProbeKit["listFetch"], listSigner = parties.wallet.did): ProbeKit {
  const { person, wallet, otherWallet } = parties;
  const documents = new Map<string, DIDDocument>();
  for (const issuer of [wallet, otherWallet]) {
    documents.set(issuer.did, { id: issuer.did, verificationMethod: [methodOf(issuer, "Multikey")], assertionMethod: [issuer.kid] });
  }
  const personDocument = {
    id: person.did, verificationMethod: [methodOf(person)], assertionMethod: [person.kid],
    service: [{ id: "#list-signer", type: "KyaOsStatusListSigner", serviceEndpoint: listSigner }],
  };
  documents.set(person.did, personDocument);
  // Each kit belongs to one run on one host, and answers for its lists in that run alone.
  let readers: ProbeReaders | undefined;
  return {
    listFetch,
    custom,
    readers({ didResolver: own, statusListResolver, useFixtureList, explicitSigners, dependencyTimeoutMs, development, verifierOver }) {
      if (readers) return readers;
      const didResolver: DIDResolver = {
        resolve: async did => documents.get(did) ?? (isProbeDid(did) ? null : await own.resolve(did)),
        ...(own.methods === undefined ? {} : { methods: own.methods }),
      };
      const local = createStatusListReaders({
        fetchProvider: listFetch, didResolver, dependencyTimeoutMs, cacheTtlMs: 0, development, reportFailures: false,
        // Every run signs a list of its own under one signer and URL. In a memory shared with another run, the later list would make the other's an older one.
        versionsSeen: new WebvhVersionsSeen(),
      })(explicitSigners ? { [wallet.did]: [LIST, OTHER_LIST] } : undefined);
      const statuses = useFixtureList ? local : statusListResolver && hostFirst(statusListResolver, local, custom);
      readers = { verifier: verifierOver(didResolver, statuses, false), didResolver };
      return readers;
    },
  };
}

async function signedList(signedBy: Party): Promise<ProbeKit["listFetch"]> {
  const key = { ...publicJwk(signedBy), d: Buffer.from(signedBy.privateKey, "base64").toString("base64url") };
  const now = Date.now();
  const list = await signStatusListCredential(
    {
      "@context": ["https://www.w3.org/ns/credentials/v2"],
      id: LIST,
      type: ["VerifiableCredential", "BitstringStatusListCredential"],
      issuer: signedBy.did,
      validFrom: new Date(now - 60_000).toISOString(),
      validUntil: new Date(now + 300_000).toISOString(),
      credentialSubject: { id: `${LIST}#list`, type: "BitstringStatusList", statusPurpose: "revocation", encodedList: ENCODED_LIST },
    },
    { kid: signedBy.kid, signRaw: (payload) => ed25519SignRaw(key, payload).then(base64urlEncodeFromBytes) },
  );
  const body = JSON.stringify(list);
  return {
    [ADDRESS_PINNING]: async () => undefined,
    fetch: async (url: string) => url === LIST ? new Response(body) : new Response("not found", { status: 404 }),
  } as ProbeKit["listFetch"];
}

/** One signed list per signer. Each presentation gets a fresh proof except the deliberate replay. */
export async function createGrantFixtures(crypto: CryptoProvider, serverDid: string): Promise<(defect?: Defect) => Promise<Probe>> {
  const parties = await makeParties(crypto);
  const custom: CustomReader = {};
  const ordinary = makeKit(parties, custom, await signedList(parties.wallet));
  // Vary one input at a time. Keep the underlying grant fixed for note and holder proof cases.
  // The control, altered bounds and revocation cases have their own credentials.
  let unchanged: Grant | undefined;
  let unchangedNote: string | undefined;
  return async (defect?: Defect): Promise<Probe> => {
    let kit = ordinary;
    if (defect?.listSigner) kit = makeKit(parties, custom, ordinary.listFetch, parties.otherWallet.did);
    if (defect?.listSignedBy) kit = makeKit(parties, custom, await signedList(parties.otherWallet));
    const issued = defect?.rule === "note" || defect?.rule === "proof"
      ? (unchanged ??= await issue(crypto, parties, serverDid))
      : await issue(crypto, parties, serverDid, defect);
    const { grant } = issued;
    const note = defect?.rule === "proof"
      ? (unchangedNote ??= await signNote(crypto, parties, issued))
      : await signNote(crypto, parties, issued, defect);
    const by = defect?.proof === "agent" ? parties.stranger : parties.agent;
    const proof = defect?.proof === "none" ? undefined : await generateRequestProof({
      identity: by, crypto, args: {}, delegation: grant,
      toolName: defect?.proof === "tool" ? "another.tool" : TOOL,
      audience: defect?.proof === "audience" ? OTHER_SERVER : serverDid,
    });
    return { grant, note, proof, kit };
  };
}
