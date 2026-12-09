/**
 * JSON read so that an object can say only one thing under each name. `JSON.parse` keeps the last
 * of two members with the same name, and another reader may keep the first: text that names a
 * member twice reads as two different objects to two readers, and a check made by one of them
 * says nothing about what the other acts on. RFC 7519 §4 has the claim names of a token "MUST be
 * unique", and RFC 7515 §4 its header parameter names, and each lets a parser either reject a
 * duplicate or keep the last. What is read here rejects it, at any depth.
 *
 * The text is a sender's, so what is thrown quotes nothing of it but a name given twice, as one
 * printed line. And an object's members are given in the order the text writes them only when it
 * is asked for ({@link parseStrictJsonAt}): `JSON.parse` puts a name that is an array index, such
 * as `"7"`, before every other, in ascending order.
 */

import { sanitizeForMessage } from './message-text.js';

/** The most characters of a name given twice that what is thrown quotes, before the mark of a cut. */
const QUOTED_NAME_LENGTH = 64;

/**
 * The value `text` holds as JSON, read only when no object in it, at any depth, names a member
 * twice. Two names are the same when they are the same once their escapes are read, so `"a"` and
 * `"\u0061"` are one name.
 *
 * @throws {SyntaxError} when `text` is not JSON, or an object in it names a member twice.
 */
export function parseStrictJson(text: string): unknown {
  return parseStrictJsonAt(text, undefined).value;
}

/**
 * The value `text` holds as JSON, read as {@link parseStrictJson} reads it, and the names of the
 * object at `path`, in the order the text writes them: the object under the first name of the path
 * in the outermost object, under the second name in that one, and so on. A path of no names is the
 * outermost value. `names` is `undefined` when no object is there, and when no path is given.
 *
 * @throws {SyntaxError} when `text` is not JSON, or an object in it names a member twice.
 */
export function parseStrictJsonAt(text: string, path: readonly string[] | undefined): { value: unknown; names: string[] | undefined } {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new SyntaxError('The text is not JSON');
  }
  return { value, names: namesAt(text, path) };
}

/**
 * One object or list open where the text is read: the names an object has given so far, in order,
 * or `undefined` for a list, the name of its member being read, and whether the object is under
 * each name of the path so far.
 */
interface Open {
  names: Set<string> | undefined;
  member: string | undefined;
  onPath: boolean;
}

/**
 * Walk text already read as JSON, keeping for each object open at that point the names it has
 * given so far, and answer the names of the object at `path`. What is open is kept on a list, not
 * on the call stack, so text that nests deeply costs memory in proportion to its length and
 * nothing more.
 *
 * @throws {SyntaxError} when an object in it names a member twice.
 */
function namesAt(text: string, path: readonly string[] | undefined): string[] | undefined {
  const open: Open[] = [];
  let found: Set<string> | undefined;
  // Whether the next string is a name: right after `{`, or after a `,` inside an object. It is read
  // only for a string with an object open, which in JSON comes straight after a `{`, a `,`, or the
  // `:` after a name it was cleared at, so nothing else needs to set it.
  let name = false;
  for (let at = 0; at < text.length; at += 1) {
    const char = text[at];
    if (char === '"') {
      let end = at + 1;
      while (text[end] !== '"') end += text[end] === '\\' ? 2 : 1;
      const inside = open[open.length - 1];
      if (name && inside?.names !== undefined) {
        const given = JSON.parse(text.slice(at, end + 1)) as string;
        if (inside.names.has(given)) {
          throw new SyntaxError(`JSON names the member ${JSON.stringify(sanitizeForMessage(given, QUOTED_NAME_LENGTH))} twice in one object`);
        }
        inside.names.add(given);
        inside.member = given;
        name = false;
      }
      at = end;
    } else if (char === '{' || char === '[') {
      const outer = open[open.length - 1];
      const depth = open.length;
      const onPath = path !== undefined && depth <= path.length && (outer === undefined || (outer.onPath && outer.member === path[depth - 1]));
      const names = char === '{' ? new Set<string>() : undefined;
      if (onPath && depth === path.length && names !== undefined) found = names;
      open.push({ names, member: undefined, onPath });
      name = names !== undefined;
    } else if (char === '}' || char === ']') {
      open.pop();
    } else if (char === ',') {
      name = open[open.length - 1]?.names !== undefined;
    }
  }
  return found === undefined ? undefined : [...found];
}
