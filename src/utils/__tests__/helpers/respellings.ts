/** The base64url alphabet, in the order of the six bits each character stands for. */
const BASE64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/**
 * Spellings of `token`, a compact JWS, that carry its signature's bytes as a JWS library reads
 * them: one of the spare bits of the signature's last character flipped, white space after it or
 * inside it, and the padding RFC 7515 leaves out. Each verifies wherever `token` does.
 *
 * @throws when the signature's last character has no spare bits, as one of a length divisible by
 *   three has: no flip and no padding would then be a respelling.
 */
export function respellings(token: string): Record<string, string> {
  const signature = token.slice(token.lastIndexOf('.') + 1);
  if (signature.length % 4 === 0) throw new Error('a signature of a length divisible by three has no spare bits to respell');
  const last = BASE64URL.indexOf(token.at(-1) as string);
  return {
    'a spare bit of its last character flipped': `${token.slice(0, -1)}${BASE64URL[last ^ 1] as string}`,
    'a trailing space': `${token} `,
    'a trailing line feed': `${token}\n`,
    'a line feed inside its signature': `${token.slice(0, -8)}\n${token.slice(-8)}`,
    'the padding it leaves out': `${token}${'='.repeat(4 - (signature.length % 4))}`,
  };
}
