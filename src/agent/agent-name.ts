/**
 * The name an agent states of itself when it has a person asked for a grant: its own word, which the
 * wallet shows beside the agent's DID and never in its place. A wallet takes a name in one form alone,
 * since the agent's proof covers it as sent: 1 to {@link AGENT_NAME_MAX} code points, in NFC, with no
 * space at either end and none of the code points {@link REFUSED} lists.
 */

/** The longest a name is, in code points. */
export const AGENT_NAME_MAX = 64;

/**
 * The code points a name may not hold, as the first and last of each range, as of Unicode 17.0: the
 * controls (Cc), the format characters (Cf: the bidirectional overrides and isolates, the zero width
 * characters, the tags), the line and paragraph separators (Zl, Zp), every space but U+0020 (Zs),
 * private use (Co), and the surrogates (Cs). It is written out, not read from the runtime's Unicode
 * tables, which differ from one runtime to the next, so that a name one takes is a name every other does.
 */
const REFUSED: readonly (readonly [first: number, last: number])[] = [
  [0x0, 0x1f], // Cc
  [0x7f, 0xa0], // Cc, Zs
  [0xad, 0xad], // Cf
  [0x600, 0x605], // Cf
  [0x61c, 0x61c], // Cf
  [0x6dd, 0x6dd], // Cf
  [0x70f, 0x70f], // Cf
  [0x890, 0x891], // Cf
  [0x8e2, 0x8e2], // Cf
  [0x1680, 0x1680], // Zs
  [0x180e, 0x180e], // Cf
  [0x2000, 0x200f], // Cf, Zs
  [0x2028, 0x202f], // Cf, Zl, Zp, Zs
  [0x205f, 0x2064], // Cf, Zs
  [0x2066, 0x206f], // Cf
  [0x3000, 0x3000], // Zs
  [0xd800, 0xf8ff], // Cs, Co
  [0xfeff, 0xfeff], // Cf
  [0xfff9, 0xfffb], // Cf
  [0x110bd, 0x110bd], // Cf
  [0x110cd, 0x110cd], // Cf
  [0x13430, 0x1343f], // Cf
  [0x1bca0, 0x1bca3], // Cf
  [0x1d173, 0x1d17a], // Cf
  [0xe0001, 0xe0001], // Cf
  [0xe0020, 0xe007f], // Cf
  [0xf0000, 0xffffd], // Co
  [0x100000, 0x10fffd], // Co
];

const isRefused = (character: string): boolean => {
  const point = character.codePointAt(0)!;
  return REFUSED.some(([first, last]) => point >= first && point <= last);
};

/** `text` in NFC, with no run of spaces and none at either end. */
const tidy = (text: string): string => text.normalize('NFC').replace(/ {2,}/g, ' ').replace(/^ | $/g, '');

/**
 * A name a wallet takes, made from `text`, any word an agent has of itself, such as its client's name:
 * white space is read as a space, the refused characters are left out, and what is left is cut at
 * {@link AGENT_NAME_MAX} code points. `undefined` where nothing is left, or `text` is no text.
 */
export function asAgentName(text: unknown): string | undefined {
  if (typeof text !== 'string') return undefined;
  const kept = [...text.replace(/[\t\n\r\f\v]/g, ' ')].filter((character) => !isRefused(character)).join('');
  const name = tidy([...tidy(kept)].slice(0, AGENT_NAME_MAX).join(''));
  return name === '' ? undefined : name;
}
