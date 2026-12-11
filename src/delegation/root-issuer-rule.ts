/**
 * The rule every API that accepts a delegation chain from a caller holds its options to: it must
 * name whose roots it takes, or say why it need not.
 *
 * `trustedRootIssuers` pins the chain's root, the issuer accountable for the authority (SPEC §6):
 * it names the DIDs allowed to grant authority. Where an API takes it, `resourceOwner` pins the
 * root too, to the one DID that owns the resource. `trustedRootWallets`, where an API takes it (none
 * takes both), pins no root: it names the wallets whose entry notes may admit one, so it admits any
 * person whose DID document names a listed wallet, and what that person may do is left to the host.
 * It meets the rule all the same, since the server has said whose roots it takes. With none of
 * them, a delegation from any issuer is accepted, including one an agent signs for itself, so the
 * check means nothing. Outside development such an API refuses to run, naming every fix;
 * `development: true`, or `allowAnyRootIssuer: true` by name, lets it run with one warning. The
 * middleware (`../middleware/with-kya-os.root-issuers.ts`) and the Entity Card guards
 * (`../card/request-root-issuers.ts`) both decide by {@link rootIssuerPolicy} and say so in the
 * words built here, each with its own option names, so the two never drift apart.
 */

import { describeValue } from '../utils/describe-value.js';
import { developmentSwitch } from '../utils/development-mode.js';
import { assertTrustedRootIssuers, assertTrustedRootWallets } from './root-admission.js';

/** How an API names the options of the rule in its messages. */
export interface RootIssuerOptionNames {
  /** What comes before each option's name: `"delegation."` on the middleware, `""` on the Card. */
  readonly prefix: string;
  /** Whether the API takes `resourceOwner`, which pins the root too, so its messages name it beside the list. */
  readonly resourceOwner: boolean;
  /** Whether the API takes `trustedRootWallets`, which meets the rule too, pinning no root, so its messages name it beside the list. */
  readonly rootWallets?: boolean;
}

/** An API's settings for the rule, as its caller gave them. */
export interface RootIssuerSettings {
  readonly trustedRootIssuers: unknown;
  readonly allowAnyRootIssuer: unknown;
  /** The `resourceOwner` option, for an API that takes one. */
  readonly resourceOwner?: unknown;
  /** The `trustedRootWallets` option, for an API that takes one. */
  readonly trustedRootWallets?: unknown;
  /** Whether development is on, as the API's own switch has read it. */
  readonly development: boolean;
}

/** What an API may do with a delegation chain under its settings. */
export interface RootIssuerPolicy {
  /**
   * `pinned` when a setting meets the rule, by pinning the root or, for `trustedRootWallets`, by
   * naming the wallets whose notes admit one; `any-issuer` when none does but `allowAnyRootIssuer`
   * or development lets the API run anyway; and `unpinned` when none does and nothing lets it.
   */
  readonly kind: 'pinned' | 'any-issuer' | 'unpinned';
  /** The message of the `Error` an `unpinned` API throws when `entry` is about to accept a chain. */
  refusal(entry: string): string;
  /** The warning an `any-issuer` API logs once, where `entry` names the API that would otherwise throw. */
  warning(entry: string): string;
}

/**
 * The policy of an API whose settings are `settings`, named in its messages as `names` says.
 *
 * Throws a `TypeError`, naming the option, for a `trustedRootIssuers` that is not an array of DIDs,
 * for a `trustedRootWallets` that is not an array of DIDs, where the API takes it, for an
 * `allowAnyRootIssuer` that is not a boolean, and for `allowAnyRootIssuer: true` beside a setting
 * that meets the rule, an empty list included, since the two contradict each other.
 */
export function rootIssuerPolicy(settings: RootIssuerSettings, names: RootIssuerOptionNames): RootIssuerPolicy {
  const { prefix } = names;
  assertTrustedRootIssuers(settings.trustedRootIssuers, prefix);
  if (names.rootWallets === true) assertTrustedRootWallets(settings.trustedRootWallets, prefix);
  const allowAny = readAllowAnyRootIssuer(settings.allowAnyRootIssuer, prefix);
  const pin = pinOf(settings, names);
  if (allowAny && pin !== undefined) {
    throw new TypeError(
      `[kya-os] ${prefix}allowAnyRootIssuer is true and ${prefix}${pin.option} is set, and they contradict each ` +
        `other: ${pin.trusts}, and allowAnyRootIssuer trusts every issuer. Set one or the other.`,
    );
  }
  const kind = pin !== undefined ? 'pinned' : allowAny || settings.development ? 'any-issuer' : 'unpinned';
  return {
    kind,
    refusal: (entry) =>
      `[kya-os] ${unpinned(names)}, so ${entry} would accept a delegation from any issuer, including one an agent ` +
      `signs for itself. ${pinFix(names)}; in local development, set development: true; to accept any issuer ` +
      `anyway, set ${prefix}allowAnyRootIssuer: true.`,
    warning: (entry) => {
      const pins = names.resourceOwner || names.rootWallets === true ? 'one of them' : 'it';
      const because = allowAny
        ? `${prefix}allowAnyRootIssuer is true`
        : `development is true; outside development, ${entry} throws without ${pins}`;
      return (
        `[kya-os] ${unpinned(names)}, so a delegation from any issuer is accepted, including one an agent signs ` +
        `for itself, because ${because}. ${pinFix(names)}.`
      );
    },
  };
}

/**
 * Whether `value`, the `development` option of an API named `setting` that reads no host, turns
 * development on, which lets the API accept any issuer. It is checked as everywhere else: anything
 * but a boolean throws a `TypeError`, and `true` throws an `Error` naming every fix while `NODE_ENV`
 * is `production`. The API's root-issuer warning says what it changes, so it logs nothing itself.
 */
export function rootIssuerDevelopment(value: unknown, setting: string, names: RootIssuerOptionNames): boolean {
  return developmentSwitch(
    value,
    setting,
    'development: true accepts a delegation from any issuer and must never run in production. Remove it, and ' +
      `${lowerFirst(pinFix(names))}; to accept any issuer anyway, set ${names.prefix}allowAnyRootIssuer: true.`,
  );
}

/** The option that meets the rule, and what it trusts, or `undefined` when none does. */
function pinOf(
  settings: RootIssuerSettings,
  names: RootIssuerOptionNames,
): { option: string; trusts: string } | undefined {
  if (settings.trustedRootIssuers !== undefined) {
    return { option: 'trustedRootIssuers', trusts: 'the list names the only issuers to trust' };
  }
  if (names.resourceOwner && settings.resourceOwner !== undefined) {
    return { option: 'resourceOwner', trusts: 'resourceOwner names the only issuer to trust' };
  }
  if (names.rootWallets === true && settings.trustedRootWallets !== undefined) {
    return { option: 'trustedRootWallets', trusts: 'the list names the only wallets whose entry notes admit a root' };
  }
  return undefined;
}

/** `value`, the `allowAnyRootIssuer` option: absent reads as `false`, and any other value but a boolean throws. */
function readAllowAnyRootIssuer(value: unknown, prefix: string): boolean {
  if (value === undefined || typeof value === 'boolean') return value === true;
  throw new TypeError(`[kya-os] ${prefix}allowAnyRootIssuer must be true or false (got a value ${describeValue(value)})`);
}

/**
 * That no option meets the rule, in the API's own option names. With `trustedRootWallets` it still
 * opens with "<prefix>trustedRootIssuers is not set", the words an operator may already look for.
 */
function unpinned({ prefix, resourceOwner, rootWallets }: RootIssuerOptionNames): string {
  if (resourceOwner) return `neither ${prefix}trustedRootIssuers nor ${prefix}resourceOwner is set`;
  if (rootWallets === true) return `${prefix}trustedRootIssuers is not set and neither is ${prefix}trustedRootWallets`;
  return `${prefix}trustedRootIssuers is not set`;
}

/** How to meet the rule, in the API's own option names. */
function pinFix({ prefix, resourceOwner, rootWallets }: RootIssuerOptionNames): string {
  const byResource = resourceOwner ? `, or ${prefix}resourceOwner to the DID that owns the resource` : '';
  const wallets = rootWallets === true ? `, or ${prefix}trustedRootWallets to the wallets whose entry notes may admit a root` : '';
  return `Set ${prefix}trustedRootIssuers to the DIDs allowed to grant authority${byResource}${wallets}`;
}

/** `text` with its first letter in lower case, to follow a comma. */
function lowerFirst(text: string): string {
  return text.charAt(0).toLowerCase() + text.slice(1);
}
