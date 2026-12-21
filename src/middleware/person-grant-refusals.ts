/**
 * The refusal suite of `kya-person-grant-1`: a fixed set of bad grants, each a good one with ONE defect, and the good one itself as a control,
 * run through the server's OWN check with its own settings, so that a gate that would admit a bad grant is found before it serves.
 *
 * What is fixed is the recipes. Every key is made at run time with the server's own crypto provider and is never written down, and every DID of
 * a probe is a did:web on `probe.invalid`, a domain no one can register or resolve, so a copy of one proves nothing to anyone: the DIDs are known
 * only to a probe's own trust (`./person-grant-probe-kit.ts`), which nothing a caller can set or the package exports can make for a real call.
 *
 * A probe replaces three inputs of the server's check, for its own DIDs alone: the wallet list is the probe's one wallet, the server's resolver
 * is fronted so that the probe's documents and lists are answered (a host's own status list resolver is asked as it is), and the store of used
 * proofs is a throwaway. Everything else is the server's own: its audience, its rules for ends, its clock tolerance, its timeouts, its operator
 * list, its pinned roots and its own readers. It runs at the check, below where a gate writes its audit event and its warning, so a run writes
 * neither and uses none of the server's caches. What it cannot try is the server's real store of used proofs, which would keep a used proof.
 *
 * Each case ends as one of: `refused` for the code it is meant to be, `admitted` (the server would take a bad grant), `unexercised` (refused
 * for another reason, so nothing was learned) or `unfinished` (the check could not finish). The run is `failed` if any case was admitted, and
 * never `passed` if the good control grant was not itself admitted.
 */

import { signStatusListCredential } from "../card/index.js";
import { ed25519SignRaw } from "../card/proof/canonical.js";
import type { ProofSigner } from "../card/proof/types.js";
import { base64urlEncodeFromBytes } from "../utils/base64.js";
import { generateRequestProof } from "../delegation/holder-binding.js";
import { completeVCJWT, createUnsignedVCJWT } from "../delegation/utils.js";
import { logger } from "../logging/index.js";
import { muteLinesWhile } from "../logging/logger.js";
import type { CryptoProvider, NonceCacheProvider } from "../providers/base.js";
import { wrapDelegationAsVC, type CredentialStatus, type DelegationRecord } from "../types/protocol.js";
import { generateDidKeyFromBase64, didKeyFragment } from "../utils/did-helpers.js";
import { ADDRESS_PINNING } from "../utils/fetch-port.js";
import { loggedWords } from "../utils/thrown-words.js";
import { probeHostOf, probeTrust, PROBE_TLD, type ProbeHost, type ProbeKit } from "./person-grant-probe-kit.js";
import { checkHolder } from "./with-kya-os.holder.js";
import type { DIDDocument } from "../delegation/vc-verifier.types.js";
import type { RefusalCode } from "../refusal-codes.js";
import type { CallTrust } from "./with-kya-os.presentation.js";
import type { PresentedGrantCheck, PresentedGrantServer } from "./presented-grant-check.js";
import type { KyaOsMiddleware } from "./with-kya-os.types.js";

/** How one case ended. */
export type PersonGrantRefusalOutcome = "refused" | "admitted" | "unexercised" | "unfinished";

/** One bad grant, and what the server did with it. */
export interface PersonGrantRefusalCase {
  /** What is wrong with the grant. */
  readonly name: string;
  /** The part of `kya-person-grant-1` it breaks. */
  readonly rule: "note" | "bounds" | "proof" | "status";
  readonly outcome: PersonGrantRefusalOutcome;
  /** The codes the server may refuse it with for this defect. */
  readonly expected: readonly string[];
  /** The code the server refused it with, when it did. */
  readonly code?: string;
}

/** What a run found. */
export interface PersonGrantRefusalReport {
  /** `failed` when a bad grant was admitted; `unexercised` when the run could say nothing; `unfinished` when it could not finish; else `passed`. */
  readonly status: "passed" | "failed" | "unexercised" | "unfinished";
  /** How the good grant, which the cases are compared with, fared: it must be admitted for the cases to say anything. */
  readonly control: "admitted" | "refused" | "unfinished";
  /** The code the server refused the good grant with, when it did. */
  readonly controlCode?: string;
  readonly cases: readonly PersonGrantRefusalCase[];
  readonly elapsedMs: number;
}

const admittedNames = (cases: readonly PersonGrantRefusalCase[]): string =>
  cases.filter((one) => one.outcome === "admitted").map((one) => one.name).join("; ");

/** Thrown, with the report, where a server that lists wallets would admit a bad grant, so that it does not serve. */
export class PersonGrantRefusalError extends Error {
  constructor(readonly report: PersonGrantRefusalReport) {
    super(
      report.status === "failed"
        ? `[kya-os] This server would admit a bad grant, so it does not serve: ${admittedNames(report.cases)}. Its person-grant settings (delegation.trustedRootWallets and what reads the grant's status) do not refuse what kya-person-grant-1 requires.`
        : `[kya-os] The person-grant refusal suite was ${report.status}, so this server does not serve (delegation.refusalSuite is "strict").`,
    );
    this.name = "PersonGrantRefusalError";
  }
}

/** Options of a run. */
export interface PersonGrantRefusalOptions {
  /** The most the whole run may take, in milliseconds. Default 15,000. */
  readonly totalTimeoutMs?: number;
}

const WALLET = `did:web:wallet.${PROBE_TLD}`;
const OTHER_WALLET = `did:web:other-wallet.${PROBE_TLD}`;
const PERSON = `did:web:person.${PROBE_TLD}`;
const LIST = `https://lists.wallet.${PROBE_TLD}/status/1`;
const OTHER_LIST = `https://lists.wallet.${PROBE_TLD}/status/unserved`;
const REVOKED_INDEX = 7;
const CLEAR_INDEX = 3;
/** The tool every probe call names: on the reserved domain too, so that every line a check writes about a probe call names it, and is held back. */
const TOOL = `run.${PROBE_TLD}`;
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
const jwkOf = (party: Party): { kty: "OKP"; crv: "Ed25519"; x: string; d: string } => ({ kty: "OKP" as const, crv: "Ed25519" as const, x: Buffer.from(party.publicKey, "base64").toString("base64url"), d: Buffer.from(party.privateKey, "base64").toString("base64url") });
const methodOf = (party: Party, type = "JsonWebKey2020"): Record<string, unknown> => ({ id: party.kid, type, controller: party.did, publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: Buffer.from(party.publicKey, "base64").toString("base64url") } });

/** What a case changes of the good grant: the members it breaks, and nothing else. */
interface Defect {
  readonly name: string;
  readonly rule: PersonGrantRefusalCase["rule"];
  readonly expected: readonly string[];
  /** Change the payload of the grant before the person signs it. */
  readonly payload?: (payload: Record<string, any>) => void; // eslint-disable-line @typescript-eslint/no-explicit-any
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
const DEFECTS: readonly Defect[] = [
  { name: "no entry note", rule: "note", expected: UNTRUSTED, noNote: true },
  { name: "an entry note that is not in the format", rule: "note", expected: UNTRUSTED, noteText: "not.an.entrynote" },
  { name: "a wallet the server does not list", rule: "note", expected: UNTRUSTED, noteWallet: "other" },
  { name: "a note naming another grant", rule: "note", expected: UNTRUSTED, note: (note) => (note["sub"] = "urn:uuid:00000000-0000-4000-8000-000000000000") },
  { name: "a note naming another issuer", rule: "note", expected: UNTRUSTED, note: (note) => (note["grantIssuer"] = OTHER_WALLET) },
  { name: "a note naming another JWT", rule: "note", expected: UNTRUSTED, note: (note) => (note["grantSha256"] = Buffer.alloc(32, 7).toString("base64url")) },
  { name: "a note naming another status entry", rule: "note", expected: UNTRUSTED, note: (note) => (note["credentialStatus"] = entryOn(`${LIST}0`, REVOKED_INDEX)) },
  { name: "a note its wallet's key did not sign", rule: "note", expected: UNTRUSTED, noteSigner: "other" },
  { name: "a person whose DID does not name the wallet as its list signer", rule: "note", expected: UNTRUSTED, listSigner: "other" },
  { name: "no audience", rule: "bounds", expected: UNTRUSTED, payload: (p) => delete p["vc"].credentialSubject.delegation.constraints.audience },
  { name: "an audience of another server", rule: "bounds", expected: ["chain_invalid"], payload: (p) => (p["vc"].credentialSubject.delegation.constraints.audience = "did:web:another-server.probe.invalid") },
  { name: "no end", rule: "bounds", expected: UNTRUSTED, payload: (p) => { delete p["exp"]; delete p["vc"].expirationDate; delete p["vc"].credentialSubject.delegation.constraints.notAfter; } },
  { name: "an end that has passed", rule: "bounds", expected: ["delegation_expired", "token_expired"], payload: (p) => { const past = Math.floor(Date.now() / 1000) - 7200; p["exp"] = past; p["vc"].expirationDate = new Date(past * 1000).toISOString(); p["vc"].credentialSubject.delegation.constraints.notAfter = past; } },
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

/** A grant, its note and a proof for it, made for `serverDid`, with `defect` (or none) in it. */
interface Built {
  readonly grant: string;
  readonly note: string | undefined;
  readonly proofFor: (toolName: string, audience: string, by?: Party) => Promise<unknown>;
  readonly entry: CredentialStatus;
}

async function build(crypto: CryptoProvider, parties: Parties, serverDid: string, defect?: Defect): Promise<Built> {
  const { agent, person, wallet, otherWallet } = parties;
  const nowSec = Math.floor(Date.now() / 1000);
  const entry = defect?.entry === "revoked" ? entryOn(LIST, REVOKED_INDEX) : defect?.entry === "unserved" ? entryOn(OTHER_LIST, CLEAR_INDEX) : entryOn(LIST, CLEAR_INDEX);
  const record: DelegationRecord = {
    id: `del-${Math.random().toString(16).slice(2)}`,
    issuerDid: person.did,
    subjectDid: agent.did,
    vcId: `urn:uuid:${globalThis.crypto.randomUUID()}`,
    constraints: { scopes: [`${TOOL}:execute`], notAfter: nowSec + 3600, audience: serverDid },
    signature: "",
    status: "active",
    createdAt: Date.now(),
  };
  const vc = wrapDelegationAsVC(record, defect?.entry === "none" ? {} : { credentialStatus: entry });
  const { payload } = createUnsignedVCJWT(vc as unknown as Record<string, unknown>);
  defect?.payload?.(payload as unknown as Record<string, any>); // eslint-disable-line @typescript-eslint/no-explicit-any
  const signingInput = `${text({ alg: "EdDSA", typ: "JWT", kid: person.kid })}.${text(payload)}`;
  const signature = await crypto.sign(new TextEncoder().encode(signingInput), person.privateKey);
  const grant = completeVCJWT(signingInput, Buffer.from(signature).toString("base64url"));
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(grant));
  const noteWallet = defect?.noteWallet === "other" ? otherWallet : wallet;
  const notePayload: Record<string, unknown> = {
    iss: noteWallet.did,
    sub: (payload as Record<string, any>)["jti"], // eslint-disable-line @typescript-eslint/no-explicit-any
    iat: nowSec,
    grantIssuer: person.did,
    grantSha256: Buffer.from(digest).toString("base64url"),
    credentialStatus: { id: entry.id, type: entry.type, statusPurpose: entry.statusPurpose, statusListIndex: entry.statusListIndex, statusListCredential: entry.statusListCredential },
  };
  defect?.note?.(notePayload);
  const noteInput = `${text({ alg: "EdDSA", typ: "kya-entry-note+jwt", kid: `${noteWallet.did}#entry-note` })}.${text(notePayload)}`;
  const noteSigner = defect?.noteSigner === "other" ? otherWallet : noteWallet;
  const noteSignature = await crypto.sign(new TextEncoder().encode(noteInput), noteSigner.privateKey);
  const note = defect?.noNote ? undefined : (defect?.noteText ?? `${noteInput}.${Buffer.from(noteSignature).toString("base64url")}`);
  const proofFor = (toolName: string, audience: string, by: Party = agent): Promise<unknown> =>
    generateRequestProof({
      identity: { did: by.did, kid: by.kid, privateKey: by.privateKey, publicKey: by.publicKey },
      crypto,
      toolName,
      args: {},
      audience,
      delegation: grant,
    });
  return { grant, note, proofFor, entry };
}

interface Parties {
  readonly agent: Party;
  readonly person: Party;
  readonly wallet: Party;
  readonly otherWallet: Party;
  readonly stranger: Party;
}
async function makeParties(crypto: CryptoProvider): Promise<Parties> {
  const [person, wallet, otherWallet] = await Promise.all([partyAt(crypto, PERSON, "key-1"), partyAt(crypto, WALLET, "entry-note"), partyAt(crypto, OTHER_WALLET, "entry-note")]);
  const keys = await crypto.generateKeyPair();
  const did = generateDidKeyFromBase64(keys.publicKey);
  const agent: Party = { did, kid: `${did}#${didKeyFragment(did)}`, ...keys };
  const other = await crypto.generateKeyPair();
  const strangerDid = generateDidKeyFromBase64(other.publicKey);
  return { agent, person, wallet, otherWallet, stranger: { did: strangerDid, kid: `${strangerDid}#${didKeyFragment(strangerDid)}`, ...other } };
}

/**
 * The signer of a probe's list: a status list's proof is signed through `signRaw` alone (eddsa-jcs-2022), so the signer has no detached JWS and no thumbprint, which `ed25519SignerFromJwk`
 * makes with `jose` and every server that starts with this suite would then carry.
 */
function listSignerOf(party: Party): ProofSigner {
  const key = jwkOf(party);
  return {
    did: party.did,
    kid: party.kid,
    alg: "EdDSA",
    sign: () => Promise.reject(new Error("a probe's list is signed by signRaw")),
    signRaw: (payload) => ed25519SignRaw(key, payload).then(base64urlEncodeFromBytes),
  };
}

/** The probe's documents and lists: the wallets', the person's, and the list the good grant names, signed by the wallet. */
async function makeKit(parties: Parties, defect: Defect | undefined): Promise<ProbeKit> {
  const { person, wallet, otherWallet } = parties;
  const listSigner = defect?.listSigner === "other" ? otherWallet.did : wallet.did;
  const documents = new Map<string, DIDDocument>([
    [wallet.did, { id: wallet.did, verificationMethod: [{ ...methodOf(wallet, "Multikey") }], assertionMethod: [wallet.kid] } as unknown as DIDDocument],
    [otherWallet.did, { id: otherWallet.did, verificationMethod: [{ ...methodOf(otherWallet, "Multikey") }], assertionMethod: [otherWallet.kid] } as unknown as DIDDocument],
    [person.did, { id: person.did, verificationMethod: [methodOf(person)], assertionMethod: [person.kid], service: [{ id: "#list-signer", type: "KyaOsStatusListSigner", serviceEndpoint: listSigner }] } as unknown as DIDDocument],
  ]);
  // A list the wallet's note admits is the wallet's to keep: one another DID issued and signed is refused as signed by none the server trusts.
  const signedBy = defect?.listSignedBy === "other" ? otherWallet : wallet;
  const signer = listSignerOf(signedBy);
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
    signer,
  );
  const served = new Map<string, unknown>([[LIST, list]]);
  // It offers no pinning of connections, so the reader asks the provider for nothing it has none of, and says nothing of it.
  const listFetch = {
    [ADDRESS_PINNING]: async () => undefined,
    fetch: async (url: string): Promise<Response> => (served.has(url) ? new Response(JSON.stringify(served.get(url)), { status: 200 }) : new Response("not found", { status: 404 })),
  } as unknown as ProbeKit["listFetch"];
  return { documents, listFetch };
}

type Presented = { readonly admitted: true } | { readonly admitted: false; readonly code: string };

/** The grant presented to the server's own check, as a call would present it, with the proof held to the throwaway store of used proofs. */
function present(host: ProbeHost, trust: ReturnType<typeof probeTrust>, built: Built, proof: unknown, nonces: NonceCacheProvider): Promise<Presented> {
  // Whatever the server's check writes about a probe's DIDs, its tool or its lists is not for an operator to read as an attack, and is held back.
  return muteLinesWhile((line) => line.includes(PROBE_TLD), () => presentUnmuted(host, trust, built, proof, nonces));
}

async function presentUnmuted(host: ProbeHost, trust: ReturnType<typeof probeTrust>, built: Built, proof: unknown, nonces: NonceCacheProvider): Promise<Presented> {
  const check = await host.presentation.verifyEncodableDelegation(built.grant, built.note, trust);
  if (!check.valid) return { admitted: false, code: check.code ?? "unknown" };
  const holder = await checkHolder(check, { toolName: TOOL, args: {}, proof }, host.holderRule(trust.serverDid, nonces));
  if (holder.proved) return { admitted: true };
  if (holder.refused === undefined) return { admitted: true };
  return { admitted: false, code: "holder_binding_failed" satisfies RefusalCode };
}

interface Run {
  readonly started: number;
  readonly cases: PersonGrantRefusalCase[];
  control: "unfinished" | "admitted";
  stopped?: PersonGrantRefusalReport;
}

/** An incomplete run still proves any admission already observed. Snapshot it before late work can return. */
function reportOf(run: Run, interrupted = false): PersonGrantRefusalReport {
  const cases = interrupted ? run.cases.slice() : run.cases;
  const has = (outcome: PersonGrantRefusalOutcome): boolean => cases.some((one) => one.outcome === outcome);
  const status = has("admitted") ? "failed" : interrupted || has("unfinished") ? "unfinished" : has("unexercised") ? "unexercised" : "passed";
  return { status, control: run.control, cases, elapsedMs: Date.now() - run.started };
}

async function evaluate(host: ProbeHost, run: Run): Promise<PersonGrantRefusalReport> {
  const { started, cases } = run;
  const say = (line: string): void => {
    if (!run.stopped) logger.error(line);
  };
  const crypto = host.cryptoProvider;
  const parties = await makeParties(crypto);
  const nonces = host.throwawayNonces();
  const serverDid = host.serverDid;
  const trustOf = (kit: ProbeKit): CallTrust => probeTrust(host.trust, kit, WALLET);

  // The good grant, compared with every case: it must be admitted, or no case says anything.
  const goodKit = await makeKit(parties, undefined);
  const good = await build(crypto, parties, serverDid);
  const goodProof = await good.proofFor(TOOL, serverDid);
  if (run.stopped) return run.stopped;
  let control: Presented | "unfinished";
  try {
    control = await present(host, trustOf(goodKit), good, goodProof, nonces);
  } catch (error) {
    say(`[kya-os] The person-grant refusal suite could not finish: ${loggedWords(error)}`);
    control = "unfinished";
  }
  if (run.stopped) return run.stopped;
  if (control === "unfinished") return reportOf(run, true);
  if (!control.admitted && control.code === "deadline_exceeded") {
    say("[kya-os] The person-grant refusal suite could not finish: the server's own check did not answer its good control grant within its deadline, so no bad grant was tried.");
    return reportOf(run, true);
  }
  if (!control.admitted) {
    say(`[kya-os] The person-grant refusal suite could not exercise this server: it refused its good control grant with ${control.code}, so no bad grant was tried and nothing was learned. Fix what refuses it (a status list resolver of your own must be able to answer the probe's list, ${LIST}), or set delegation.refusalSuite to "off".`);
    return { status: "unexercised", control: "refused", controlCode: control.code, cases, elapsedMs: Date.now() - started };
  }

  run.control = "admitted";
  for (const defect of DEFECTS) {
    if (run.stopped) return run.stopped;
    const base = { name: defect.name, rule: defect.rule, expected: defect.expected };
    try {
      const kit = await makeKit(parties, defect);
      const built = await build(crypto, parties, serverDid, defect);
      let proof: unknown;
      if (defect.proof === "none") proof = undefined;
      else if (defect.proof === "tool") proof = await built.proofFor("another.tool", serverDid);
      else if (defect.proof === "audience") proof = await built.proofFor(TOOL, "did:web:another-server.probe.invalid");
      else if (defect.proof === "agent") proof = await built.proofFor(TOOL, serverDid, parties.stranger);
      else proof = await built.proofFor(TOOL, serverDid);
      if (run.stopped) return run.stopped;
      if (defect.proof === "twice") {
        const first = await present(host, trustOf(kit), built, proof, nonces);
        if (run.stopped) return run.stopped;
        if (!first.admitted) {
          cases.push({ ...base, outcome: "unexercised", code: first.code });
          continue;
        }
      }
      const result = await present(host, trustOf(kit), built, proof, nonces);
      if (result.admitted) cases.push({ ...base, outcome: "admitted" });
      else if (result.code === "deadline_exceeded") cases.push({ ...base, outcome: "unfinished", code: result.code });
      else cases.push({ ...base, outcome: defect.expected.includes(result.code) ? "refused" : "unexercised", code: result.code });
    } catch (error) {
      say(`[kya-os] The person-grant refusal suite could not finish "${defect.name}": ${loggedWords(error)}`);
      cases.push({ ...base, outcome: "unfinished" });
    }
  }
  if (run.stopped) return run.stopped;
  const report = reportOf(run);
  if (report.status === "failed") say(`[kya-os] This server would admit a bad grant: ${admittedNames(cases)}.`);
  else if (report.status === "unexercised") say(`[kya-os] The person-grant refusal suite could not exercise: ${cases.filter((one) => one.outcome === "unexercised").map((one) => `${one.name} (refused as ${one.code})`).join("; ")}.`);
  else if (report.status === "unfinished") say("[kya-os] The person-grant refusal suite could not finish every case: see the report.");
  return report;
}

/** `evaluate`, within the run's total time. When the time is spent, what is still going on is stopped, and writes nothing more. */
async function runWithin(host: ProbeHost, options: PersonGrantRefusalOptions): Promise<PersonGrantRefusalReport> {
  const budget = options.totalTimeoutMs ?? RUN_BUDGET_MS;
  const run: Run = { started: Date.now(), control: "unfinished", cases: [] };
  const stop = (reason: string): PersonGrantRefusalReport => {
    run.stopped = reportOf(run, true);
    const failure = run.stopped.status === "failed" ? ` This server would admit a bad grant: ${admittedNames(run.stopped.cases)}.` : "";
    logger.error(`[kya-os] The person-grant refusal suite ${reason}.${failure}`);
    return run.stopped;
  };
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<PersonGrantRefusalReport>((resolve) => {
    timer = setTimeout(() => resolve(stop(`did not finish within ${budget} ms`)), budget);
  });
  try {
    return await Promise.race([evaluate(host, run), late]);
  } catch (error) {
    return stop(`could not finish: ${loggedWords(error)}`);
  } finally {
    clearTimeout(timer);
  }
}

/** The most a run may take, in milliseconds, unless it is told otherwise: what a server can wait at its start for hooks of its own that do not answer. */
export const RUN_BUDGET_MS = 15_000;

/**
 * Run the suite through a server's own check, as the middleware `withKyaOs` or `createKyaOsMiddleware` made it, or through a
 * `createPresentedGrantCheck` result and the server it answers for. It never serves a call and writes nothing a call would: see the notes at the
 * head of this module. A host with no start, such as a gateway or a Workers runtime, calls it in its deploy test or at its own start; so does
 * a server built over the low-level `Server` with `createKyaOsMiddleware`, which never goes through the KYA-OS transport that runs it at a start.
 *
 * @throws TypeError when `target` is neither
 */
export function runPersonGrantRefusals(middleware: KyaOsMiddleware, options?: PersonGrantRefusalOptions): Promise<PersonGrantRefusalReport>;
export function runPersonGrantRefusals(check: PresentedGrantCheck, server: PresentedGrantServer, options?: PersonGrantRefusalOptions): Promise<PersonGrantRefusalReport>;
export async function runPersonGrantRefusals(target: object, serverOrOptions?: unknown, maybeOptions?: PersonGrantRefusalOptions): Promise<PersonGrantRefusalReport> {
  const forCheck = maybeOptions !== undefined || (serverOrOptions !== undefined && "serverDid" in (serverOrOptions as object));
  const options = (forCheck ? maybeOptions : (serverOrOptions as PersonGrantRefusalOptions | undefined)) ?? {};
  const host = probeHostOf(target, forCheck ? serverOrOptions : undefined);
  if (host === undefined) throw new TypeError("[kya-os] runPersonGrantRefusals takes the result of withKyaOs or createKyaOsMiddleware, or the result of createPresentedGrantCheck with the server it answers for");
  return runWithin(host, options);
}

/** How many servers' runs and reports a process remembers: past this, the oldest is forgotten, and that server's next start runs the suite again. */
const REMEMBERED = 64;
/** The runs made at a server's start, by the key of its server and settings: one for each. */
const runs = new Map<string, { report: Promise<PersonGrantRefusalReport>; at: number }>();
const reports = new Map<string, PersonGrantRefusalReport>();
/** How long an unfinished run is kept before the next start tries again, in milliseconds. */
const UNFINISHED_KEPT_MS = 60_000;

/** `map` with `value` kept under `key`, as the newest, and no more than {@link REMEMBERED} kept: the oldest goes. */
function remember<V>(map: Map<string, V>, key: string, value: V): void {
  map.delete(key);
  map.set(key, value);
  while (map.size > REMEMBERED) map.delete(map.keys().next().value!);
}

/** The last report of a run at this server's start, or `undefined`. Never throws. */
export function refusalReportOf(target: object): PersonGrantRefusalReport | undefined {
  try {
    const host = probeHostOf(target);
    return host === undefined ? undefined : reports.get(host.key);
  } catch {
    return undefined;
  }
}

/**
 * What a server does when it starts: run the suite once for the same server and settings in the whole process, however many times it is built and
 * however many start at once, and, by `delegation.refusalSuite`, refuse to serve where a bad grant was admitted (and, under "strict", where the
 * run was not a pass). Nothing else the suite does can stop a server from starting: any other failure is logged and the server serves.
 */
export async function ensurePersonGrantRefusals(target: object): Promise<void> {
  try {
    const host = probeHostOf(target);
    if (host === undefined || host.mode === "off") return;
    let entry = runs.get(host.key);
    if (entry === undefined || (Date.now() - entry.at > UNFINISHED_KEPT_MS && reports.get(host.key)?.status === "unfinished")) {
      entry = { report: runWithin(host, {}), at: Date.now() };
      remember(runs, host.key, entry);
    }
    const report = await entry.report;
    remember(reports, host.key, report);
    if (host.mode === "warn") return;
    if (report.status === "failed" || (host.mode === "strict" && report.status !== "passed")) throw new PersonGrantRefusalError(report);
  } catch (error) {
    if (error instanceof PersonGrantRefusalError) throw error;
    logger.error(`[kya-os] The person-grant refusal suite did not run, and the server starts: ${loggedWords(error)}`);
  }
}

/** The good grant of a probe, its note and a proof for it, made for `serverDid`: for the tests of this module, which present it to a real call. */
export async function grantOfProbe(crypto: CryptoProvider, serverDid: string): Promise<{ grant: string; note: string | undefined; proof: unknown }> {
  const parties = await makeParties(crypto);
  const built = await build(crypto, parties, serverDid);
  return { grant: built.grant, note: built.note, proof: await built.proofFor(TOOL, serverDid) };
}

/** How many runs and reports a process remembers: for the tests, which hold it to a bound. */
export function personGrantRefusalMemory(): { readonly runs: number; readonly reports: number } {
  return { runs: runs.size, reports: reports.size };
}
