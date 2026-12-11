/**
 * The one-time code a wallet shows the person who approved a request, which they type into the agent
 * they started: 8 characters of Crockford's base32, sent in upper case.
 */

/** A code as it is sent. */
const CODE = /^[0-9A-HJKMNP-TV-Z]{8}$/;

/**
 * The code `typed` is, as Crockford's base32 is read: without spaces and hyphens, in either case, `I`
 * and `L` as `1` and `O` as `0`. `undefined` for what is no code, which an agent does not send, so a
 * slip in typing costs no try.
 */
export function readGrantCode(typed: unknown): string | undefined {
  if (typeof typed !== 'string') return undefined;
  const code = typed.replace(/[\s\p{Pd}]/gu, '').toUpperCase().replace(/[IL]/g, '1').replace(/O/g, '0');
  return CODE.test(code) ? code : undefined;
}
