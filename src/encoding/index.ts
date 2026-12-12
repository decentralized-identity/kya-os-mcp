/**
 * `@kya-os/mcp/encoding`: RFC 8785 canonical JSON and base58, the two encodings the package signs
 * and reads keys with, for code that needs only those. A bundler that takes them from here reads
 * these modules and the checks canonical JSON calls, and nothing else of the package: none of the
 * middleware, resolvers and schemas the root reaches. The root exports the same functions.
 */
export { canonicalizeJSON } from '../utils/canonical-json.js';
export { base58Decode, base58Encode, MAX_BASE58_DECODE_LENGTH } from '../utils/base58.js';
