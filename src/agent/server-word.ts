/**
 * What an agent takes of a server's word that it needs a grant. A server's answer may hold text that a
 * stranger wrote, as a tool that reads a page or a mail does, so nothing of it is shown to a person
 * before the request in it is known to be signed by the server the agent was given the address of.
 */

import { createDidWebResolver, isDidWeb } from '../delegation/did-web-resolver.js';
import { createDidWebvhResolver } from '../delegation/did-webvh-resolver.js';
import { didHost, readGrantRequest, verifyGrantRequestSignature, type ReadGrantRequest } from '../delegation/grant-request.js';
import type { DIDResolver } from '../delegation/vc-verifier.types.js';
import type { FetchProvider } from '../providers/base.js';
import { describeValue } from '../utils/describe-value.js';
import { isName } from '../utils/guards.js';
import { ADDRESS_PINNING, type PrivateNetworkTransport } from '../utils/fetch-port.js';
import { isPrivateHost } from '../utils/private-network-rule.js';
import { GrantAgentError } from './grant-agent-error.js';

/**
 * The address of a server an agent calls: https, or http on a private or local host, as a developer's
 * own server has it.
 *
 * @throws {TypeError} for any other.
 */
export function dialledServer(serverUrl: string): URL {
  let url: URL | undefined;
  try {
    url = new URL(serverUrl);
  } catch {
    // Refused below, as an address of another kind is.
  }
  if (url?.protocol === 'https:' || (url?.protocol === 'http:' && isPrivateHost(url.hostname))) return url;
  throw new TypeError(`[kya-os] serverUrl is ${describeValue(serverUrl)}: an agent calls a server over https, or over http on a private or local host`);
}

/**
 * The server's DID, by its own unsigned word `audience`: the DID the agent was `told`, or one that
 * names the host `dialled`. A did:webvh may be kept at another host, so one that is has to be told.
 */
export function serverNamed(audience: string | undefined, dialled: URL, told: string | undefined): string {
  if (told !== undefined) {
    if (audience === undefined || audience === told) return told;
    throw new GrantAgentError('server_elsewhere', `The server at ${dialled.host} says it is ${describeValue(audience)}, and not ${describeValue(told)}, the DID it is known by`);
  }
  if (audience === undefined) throw new GrantAgentError('server_unnamed', `The server at ${dialled.host} needs a grant, and does not say which DID a grant is to name`);
  const host = didHost(audience);
  if (host === dialled.host) return audience;
  throw new GrantAgentError(
    'server_elsewhere',
    `The server says it is ${describeValue(audience)}, which names ${host === undefined ? 'no host' : describeValue(host)}, and the address called is at ${dialled.host}. ` +
      'If that is its DID, give it as serverDid',
  );
}

/** Whom a request must be by and for, and how the server's document is read. */
export interface RequestExpected {
  readonly server: string;
  readonly agentDid: string;
  readonly dialled: URL;
  readonly fetchProvider: FetchProvider;
  readonly timeoutMs: number;
}

/**
 * `signedRequest` read as the request of the server for this agent, signed by a key the server's DID
 * document lists, and still open.
 *
 * @throws {GrantAgentError} `request_invalid`, or `server_unavailable` where the document cannot be read.
 */
export async function checkedRequest(signedRequest: unknown, expected: RequestExpected): Promise<ReadGrantRequest> {
  const { server, agentDid, dialled, timeoutMs } = expected;
  const invalid = (why: string): GrantAgentError => new GrantAgentError('request_invalid', `The grant request of the server at ${dialled.host} is not taken: ${why}`);
  const request = readGrantRequest(signedRequest);
  if (request === undefined) throw invalid('it is not in the format');
  if (request.iss !== server) throw invalid(`it is by ${describeValue(request.iss)}`);
  if (request.sub !== agentDid) throw invalid('it is for another agent');
  if (request.exp <= Math.floor(Date.now() / 1000)) throw invalid('it has ended');
  const signed = await verifyGrantRequestSignature(signedRequest, { didResolver: serverResolver(expected), timeoutMs });
  if (signed.valid) return request;
  if (signed.transient) throw new GrantAgentError('server_unavailable', signed.reason!);
  throw invalid(signed.reason!);
}

/**
 * `approvalUrl`, the server's unsigned word, where it is that server's own page for `request`, which has been checked;
 * else `undefined`. It is one address in the one spelling a URL has, on the host the server's DID names, with no user
 * or password: over https, or over http where the agent calls that host so. Its fragment is the request's id and nothing
 * more. So whoever wrote it, it shows a person a page of the server that signed the request, and for that request alone.
 */
export function serverPage(approvalUrl: unknown, { iss, jti }: ReadGrantRequest, dialled: URL): string | undefined {
  if (!isName(approvalUrl)) return undefined;
  let url: URL;
  try {
    url = new URL(approvalUrl);
  } catch {
    return undefined;
  }
  const safe = url.protocol === 'https:' || (url.protocol === 'http:' && dialled.protocol === 'http:' && dialled.host === url.host);
  const own = url.host === didHost(iss) && url.username === '' && url.password === '';
  return safe && own && url.hash === `#${jti}` && url.href === approvalUrl ? approvalUrl : undefined;
}

/**
 * `fetchProvider`, asking the host `dialled` over http, as the agent calls it, where a DID names it by
 * https alone. Any other host is asked over https: what stands on the local host may be a tunnel to a
 * server whose document is elsewhere, and read over http that document would be anyone's to change.
 */
function overHttpTo(dialled: URL, fetchProvider: PrivateNetworkTransport): PrivateNetworkTransport {
  const pinning = fetchProvider[ADDRESS_PINNING]?.bind(fetchProvider);
  return {
    ...(pinning === undefined ? {} : { [ADDRESS_PINNING]: pinning }),
    async fetch(url, options) {
      if (new URL(url).host !== dialled.host) return fetchProvider.fetch(url, options);
      const response = await fetchProvider.fetch(url.replace(/^https:/, 'http:'), options);
      // The reader holds the address a response names to the one it asked for, to see a redirect that was followed.
      return Object.defineProperty(response, 'url', { value: response.url.replace(/^http:/, 'https:') });
    },
  };
}

/**
 * Resolves the DID of the server the agent was given the address of. Whoever runs the agent named that
 * server, so its document is read wherever it is, a local host included, and over http from the host
 * the agent calls so.
 */
function serverResolver({ server, dialled, fetchProvider, timeoutMs }: RequestExpected): DIDResolver {
  const transport = dialled.protocol === 'http:' ? overHttpTo(dialled, fetchProvider) : fetchProvider;
  const named = { trustedRootIssuers: [server], dependencyTimeoutMs: timeoutMs };
  return isDidWeb(server) ? createDidWebResolver(transport, named) : createDidWebvhResolver(transport, named);
}
