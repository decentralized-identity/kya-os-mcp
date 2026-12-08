/**
 * The executable contract of a did:webvh version store, as `@kya-os/mcp/delegation/testing` exports
 * it: an operator runs it against its own `WebvhVersionStore` under any test framework, or none.
 */
export {
  evaluateWebvhVersionStoreContract,
  assertWebvhVersionStoreContract,
  type WebvhVersionStoreContractCheck,
  type WebvhVersionStoreContractFixtures,
  type WebvhVersionStoreContractReport,
} from './webvh-version-store-contract.js';
