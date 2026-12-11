/**
 * What a verifier answers of a credential no authority of its trust domain's bundle vouches for,
 * whatever the cause, and the cause it told the operator. The log tells of a cause once a minute
 * for each trust domain, so a test reads the cause from `noAuthorityCode` itself: its file mocks
 * the trust bundle module with {@link withToldCauses}. This module imports nothing of that one, so
 * the mock can import it while the module is mocked.
 */
import { vi, type Mock } from 'vitest';
import { coded } from '../../refusal.js';
import type * as TrustBundle from '../../trust-bundle.js';
import type { NoAuthorityCause } from '../../trust-bundle.js';

/** The refusal of a credential no authority vouches for. */
export const UNVOUCHED = { ok: false, reason: 'trust-domain', ...coded('key_not_authorized') } as const;

let told: Mock<typeof TrustBundle.noAuthorityCode> | undefined;

/** The trust bundle module with `noAuthorityCode` spied on, for a test file's `vi.mock`. */
export function withToldCauses(module: typeof TrustBundle): typeof TrustBundle {
  told = vi.fn(module.noAuthorityCode);
  return { ...module, noAuthorityCode: told };
}

/** The cause the operator was last told a credential was refused for. */
export function lastToldCause(): NoAuthorityCause | undefined {
  return told?.mock.lastCall?.[3];
}
