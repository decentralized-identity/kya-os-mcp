/** The JSON object a segment of a compact JWS or JWE carries, as a format of this library's own reads one. */

import { strictBase64urlText } from './base64-reading.js';
import { isRecord } from './guards.js';
import { parseStrictJson } from './strict-json.js';

/** The JSON object `segment` carries, every member named once, or `undefined` for a segment that is not base64url of the UTF-8 of one. */
export function segmentObject(segment: string): Record<string, unknown> | undefined {
  const text = strictBase64urlText(segment);
  if (text === undefined) return undefined;
  try {
    const value = parseStrictJson(text);
    return isRecord(value) && !Array.isArray(value) ? value : undefined;
  } catch {
    return undefined;
  }
}
