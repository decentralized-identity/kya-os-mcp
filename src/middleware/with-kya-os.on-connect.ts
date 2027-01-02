/** What a middleware starts as its server connects, and does not wait for: kept here, off the handle callers can inspect. */

const hooks = new WeakMap<object, () => void>();

/** Have `hook` called each time a transport over `handle` starts. */
export function onConnect(handle: object, hook: () => void): void {
  hooks.set(handle, hook);
}

/** A transport over `handle` starts. */
export function connecting(handle: object): void {
  hooks.get(handle)?.();
}
