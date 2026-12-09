/**
 * The hash a workload proof token binds a token by (draft-ietf-wimse-wpt-02 §2): the base64url,
 * with no padding, of the SHA-256 of the bytes of the token's ASCII representation. `wth` binds
 * the WIT a proof rides with, `tth` the transaction token, and each member of `oth` another token,
 * its header field value with any leading or trailing spaces removed.
 */

import { base64urlEncodeFromBytes } from '../../utils/base64.js';
import { sha256 } from '../../utils/digest.js';

/** The hash of `token` as a workload proof token states it. */
export async function tokenHash(token: string): Promise<string> {
  return base64urlEncodeFromBytes(await sha256(new TextEncoder().encode(token)));
}

/**
 * Whether a workload identity proved a request made under `token`, the transaction token the
 * request carries, or under none when it is `undefined`. A WIT is presented with a WPT, which binds
 * the request's transaction token by its hash (`tth`), or binds none: it proves a request under that
 * token alone, so a proof made for another request, or another transaction, proves nothing here. A
 * JWT-SVID or an X.509-SVID binds no request, and is held to none.
 */
export async function provesUnder(identity: { readonly form: string; readonly transactionToken?: string | undefined }, token: string | undefined): Promise<boolean> {
  if (identity.form !== 'wit') return true;
  return identity.transactionToken === (token === undefined ? undefined : await tokenHash(token));
}
