/** A grant a wallet gave an agent, checked against what was asked before the agent holds it. */

import { getDelegationScopes } from '../delegation/chain-attenuation.js';
import { isIssuerUrl } from '../delegation/credential-issuer.js';
import { entryNoteMismatch, readEntryNote } from '../delegation/entry-note.js';
import type { GrantRequest } from '../delegation/grant-request.js';
import { parseVCJWT } from '../delegation/utils.js';
import { prepareVcJwtCredential } from '../delegation/vc-jwt-verify.js';
import { given, issuerOf } from '../utils/guards.js';
import { GrantAgentError } from './grant-agent-error.js';

/** A grant an agent holds: it is of use only with the agent's key, at the one server it names. */
export interface HeldGrant {
  /** The grant, a VC-JWT, exactly as the wallet gave it. */
  readonly grant: string;
  /** The wallet's entry note for it, which goes with it on every call. */
  readonly entryNote: string;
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
 * The grant and the note in `body`, a wallet's answer, as the grant `asked` for: for that agent, that
 * server and exactly those scopes, with the note of `wallet` that names this grant. Who signed them is
 * the server's to check, on every call.
 *
 * @throws {GrantAgentError} `grant_invalid`, naming the first thing that is not so.
 */
export async function heldGrantOf(body: unknown, asked: GrantRequest, wallet: string): Promise<IssuedGrant> {
  const invalid = (why: string): GrantAgentError => new GrantAgentError('grant_invalid', `The grant the wallet gave is not held: ${why}`);
  const [grant, entryNote] = [given(body, 'grant'), given(body, 'entryNote')];
  if (typeof grant !== 'string' || typeof entryNote !== 'string') throw invalid('the answer lacks the grant or its entry note');
  const read = prepareVcJwtCredential(grant, Date.now());
  if ('failure' in read) throw invalid('it is not a grant that can be used now');
  const { subjectDid, constraints } = read.vc.credentialSubject.delegation;
  if (subjectDid !== asked.sub) throw invalid('it is for another agent');
  if (constraints.audience !== asked.iss) throw invalid('it is for another server');
  const scopes = getDelegationScopes(read.vc).sort();
  if (scopes.join(' ') !== asked.scopes.join(' ')) throw invalid('it does not grant exactly what was asked');
  const note = readEntryNote(entryNote);
  if (note?.wallet !== wallet || (await entryNoteMismatch(note, read.vc, grant)) !== undefined) throw invalid("its entry note is not the wallet's note of it");
  return Object.freeze({ grant, entryNote, server: asked.iss, scopes, issuer: read.issuerDid, ...(constraints.notAfter === undefined ? {} : { expires: constraints.notAfter }) });
}
