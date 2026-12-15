/** A grant a wallet gave an agent, checked against what was asked before the agent holds it. */

import { getDelegationScopes } from '../delegation/chain-attenuation.js';
import { credentialIssuerDid } from '../delegation/credential-issuer.js';
import { parseVCJWT } from '../delegation/utils.js';
import { entryNoteMismatch, readEntryNote } from '../delegation/entry-note.js';
import type { GrantRequest } from '../delegation/grant-request.js';
import { prepareVcJwtCredential } from '../delegation/vc-jwt-verify.js';
import { extractDelegationFromVC } from '../types/delegation-credential.js';
import { given } from '../utils/guards.js';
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
  /** When it ends, in seconds since the epoch, where it says. */
  readonly expires?: number;
  /**
   * The DID the grant names as its issuer, the person's. It is what the grant SAYS: the agent does not check the signature, which the server does on every
   * call, and a grant that names an issuer falsely is one the server refuses. A grant stored by an earlier release has none, and its issuer is read from it.
   */
  readonly issuer?: string;
}

/** The issuer `grant` names: its own `issuer`, or, for one stored with none, the one its JWT names; `undefined` where it names none. */
export function issuerOfHeld(grant: HeldGrant): string | undefined {
  if (typeof grant.issuer === 'string' && grant.issuer !== '') return grant.issuer;
  try {
    const vc = parseVCJWT(grant.grant)?.payload?.vc;
    return vc === undefined ? undefined : credentialIssuerDid(vc as never);
  } catch {
    return undefined;
  }
}

/**
 * The grant and the note in `body`, a wallet's answer, as the grant `asked` for: for that agent, that
 * server and exactly those scopes, with the note of `wallet` that names this grant. Who signed them is
 * the server's to check, on every call.
 *
 * @throws {GrantAgentError} `grant_invalid`, naming the first thing that is not so.
 */
export async function heldGrantOf(body: unknown, asked: GrantRequest, wallet: string): Promise<HeldGrant> {
  const invalid = (why: string): GrantAgentError => new GrantAgentError('grant_invalid', `The grant the wallet gave is not held: ${why}`);
  const [grant, entryNote] = [given(body, 'grant'), given(body, 'entryNote')];
  if (typeof grant !== 'string' || typeof entryNote !== 'string') throw invalid('the answer lacks the grant or its entry note');
  const read = prepareVcJwtCredential(grant, Date.now());
  if ('failure' in read) throw invalid('it is not a grant that can be used now');
  const { subjectDid, constraints } = extractDelegationFromVC(read.vc);
  if (subjectDid !== asked.sub) throw invalid('it is for another agent');
  if (constraints.audience !== asked.iss) throw invalid('it is for another server');
  const scopes = getDelegationScopes(read.vc).sort();
  if (scopes.join(' ') !== asked.scopes.join(' ')) throw invalid('it does not grant exactly what was asked');
  const issuer = credentialIssuerDid(read.vc);
  if (issuer === undefined) throw invalid('it names no issuer');
  const note = readEntryNote(entryNote);
  if (note?.wallet !== wallet || (await entryNoteMismatch(note, read.vc, grant)) !== undefined) throw invalid("its entry note is not the wallet's note of it");
  return { grant, entryNote, server: asked.iss, scopes, issuer, ...(constraints.notAfter === undefined ? {} : { expires: constraints.notAfter }) };
}
