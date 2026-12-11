/**
 * A `fetch` for an MCP client library, such as the MCP SDK's `StreamableHTTPClientTransport`, through
 * which an agent reads why a server refused it in its HTTP status.
 */

import { readCappedBody } from '../utils/bounded-read.js';
import { given, isRecord } from '../utils/guards.js';

/** The most of a refusal that is read, in bytes. */
const MOST_BYTES = 65_536;

/** `response`'s body as text, and `undefined` where it is none, is too long or is cut off. */
async function bodyOf(response: Response): Promise<string | undefined> {
  if (response.body === null) return undefined;
  try {
    const bytes = await readCappedBody(response.body, { maxBytes: MOST_BYTES, tooLarge: () => new Error('too long') });
    return new TextDecoder().decode(bytes);
  } catch {
    return undefined;
  }
}

const saysWhatItNeeds = (text: string): boolean => {
  try {
    return isRecord(given(given(given(JSON.parse(text), 'error'), 'data'), 'needs_authorization'));
  } catch {
    return false;
  }
};

/**
 * `fetcher`, with one answer changed: a 401 whose body is a JSON-RPC error that says in
 * `data.needs_authorization` what grant the server needs is answered as that JSON-RPC error, with
 * status 200. A client library takes a 401 for its own sign-in and drops the body, so without this the
 * `send` of a {@link createGrantAgent} agent never sees it. Every other answer is as it came.
 */
export function refusalReadingFetch(fetcher: typeof globalThis.fetch = globalThis.fetch): typeof globalThis.fetch {
  return async (input, init) => {
    const response = await fetcher(input, init);
    if (response.status !== 401) return response;
    const text = await bodyOf(response.clone());
    if (text === undefined || !saysWhatItNeeds(text)) return response;
    return new Response(text, { status: 200, headers: { 'content-type': 'application/json' } });
  };
}
