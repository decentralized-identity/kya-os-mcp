/** A grant a wallet gave an agent, checked against what was asked before the agent holds it. */

import { isShowing } from '../delegation/attestations-asked.js';
import { getDelegationScopes } from '../delegation/chain-attenuation.js';
import { isIssuerUrl } from '../delegation/credential-issuer.js';
import { entryNoteMismatch, readEntryNote } from '../delegation/entry-note.js';
import type { GrantRequest } from '../delegation/grant-request.js';
import { parseVCJWT } from '../delegation/utils.js';
import { prepareVcJwtCredential } from '../delegation/vc-jwt-verify.js';
import { given, isRecord, issuerOf } from '../utils/guards.js';
import { GrantAgentError } from './grant-agent-error.js';

/** A grant an agent holds: it is of use only with the agent's key, at the one server it names. */
export interface HeldGrant {
  /** The grant, a VC-JWT, exactly as the wallet gave it. */
  readonly grant: string;
  /** The wallet's entry note for it, which goes with it on every call. */
  readonly entryNote: string;
  /**
   * What the person showed the server, for a tool that asks for it, as the wallet gave it: it goes with the grant on every call. It is encrypted to the
   * server, and the agent cannot read it. Absent where the server asked for nothing.
   */
  readonly showing?: string;
  /** The DID of the server it is for. */
  readonly server: string;
  /** The scopes it grants. */
  readonly scopes: readonly string[];
  /** The scopes that were asked with them and that the person did not allow. Absent where they allowed all that was asked. */
  readonly notAllowed?: readonly string[];
  /** When it ends, in seconds since the epoch, where it says. */
  readonly expires?: number;
  /**
   * The DID the grant names as its issuer, the person's. It is what the grant SAYS: the agent does not check the signature, which the server does on every
   * call, and a grant that names an issuer falsely is one the server refuses. A grant stored by an earlier release has none, and its issuer is read from it.
   */
  readonly issuer?: string;
}

/** Within the agent, every grant has an issuer read from the grant itself. */
export type IssuedGrant = HeldGrant & { readonly issuer: string };

/**
 * Check the issuer on restore, including for expired grants that still establish the first issuer.
 * Snapshot the grant so that a later edit to the host's saved copy cannot change what we send.
 */
export function restoreGrant({ grant, issuer: saved, ...rest }: HeldGrant): IssuedGrant {
  const claims = typeof grant === 'string' ? parseVCJWT(grant)?.payload : undefined;
  const issuer = issuerOf(claims?.vc?.issuer);
  const delegation = given(claims?.vc?.credentialSubject, 'delegation');
  if (!issuer || !isIssuerUrl(issuer) || claims?.iss !== issuer || given(delegation, 'issuerDid') !== issuer || (saved !== undefined && saved !== issuer)) {
    throw new TypeError('[kya-os] Missing or inconsistent issuer in saved grant');
  }
  return Object.freeze({ ...rest, grant, issuer });
}

/**
 * The grant and the note in `body`, a wallet's answer, as the grant `asked` for: for that agent and that
 * server, with one or more of those scopes and no other, lasting no longer than was asked, and with the
 * note of `wallet` that names this grant. The person may allow less than was asked, and what they left out
 * is `notAllowed`. Where the server asks the person to show something, the answer has the showing too. Who
 * signed them is the server's to check, on every call.
 *
 * @throws {GrantAgentError} `grant_invalid`, naming the first thing that is not so.
 */
export async function heldGrantOf(body: unknown, asked: GrantRequest, wallet: string): Promise<IssuedGrant> {
  const invalid = (why: string): GrantAgentError => new GrantAgentError('grant_invalid', `The grant the wallet gave is not held: ${why}`);
  const { grant, entryNote, showing: shown }: Record<string, unknown> = isRecord(body) ? body : {};
  if (typeof grant !== 'string' || typeof entryNote !== 'string') throw invalid('the answer lacks the grant or its entry note');
  const read = prepareVcJwtCredential(grant, Date.now());
  if ('failure' in read) throw invalid('it is not a grant that can be used now');
  // What nobody asked for is not carried.
  const showing = asked.attestations === undefined ? undefined : shown;
  if (asked.attestations !== undefined && !isShowing(showing)) throw invalid('the answer lacks what the server asks the person to show');
  const { subjectDid, constraints } = read.vc.credentialSubject.delegation;
  if (subjectDid !== asked.sub) throw invalid('it is for another agent');
  if (constraints.audience !== asked.iss) throw invalid('it is for another server');
  const scopes = getDelegationScopes(read.vc).sort();
  const allowed = asked.scopes.filter((scope) => scopes.includes(scope));
  if (scopes.length === 0 || scopes.join(' ') !== allowed.join(' ')) throw invalid('it does not grant what was asked, or a part of it');
  const notAllowed = asked.scopes.filter((scope) => !scopes.includes(scope));
  // From the grant's own time, not the agent's, whose clock may be behind the wallet's.
  const { iat = Math.floor(Date.now() / 1000), exp = Infinity } = parseVCJWT(grant)!.payload;
  if (Math.min(exp, constraints.notAfter ?? Infinity) - iat > asked.maxGrantSeconds) throw invalid('it lasts longer than was asked');
  const note = readEntryNote(entryNote);
  if (note?.wallet !== wallet || (await entryNoteMismatch(note, read.vc, grant)) !== undefined) throw invalid("its entry note is not the wallet's note of it");
  return Object.freeze({
    grant, entryNote, server: asked.iss, scopes, issuer: read.issuerDid,
    ...(isShowing(showing) ? { showing } : {}),
    ...(notAllowed.length === 0 ? {} : { notAllowed }),
    ...(constraints.notAfter === undefined ? {} : { expires: constraints.notAfter }),
  });
}
