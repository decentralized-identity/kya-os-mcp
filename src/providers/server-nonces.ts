/**
 * Where used nonces are kept when a process holds more than one server: one store for them all, in
 * which each server's nonces are kept under its own DID.
 */

import { NonceCacheProvider } from './base.js';
import { MemoryNonceCacheProvider } from './memory.js';

/** Where the process keeps its default store, shared by every copy of the package it loads. */
const DEFAULT_STORE = Symbol.for('@kya-os/mcp/default-nonce-store');

/**
 * The store of used nonces for every server of the process whose host gave none: made the first time
 * it is asked for, and the same one after. A host may build a server for each session, and a nonce
 * one of them has taken is then taken for the others too. Read it through {@link ServerNonces}.
 */
export function defaultNonceStore(): MemoryNonceCacheProvider {
  const registry = globalThis as { [key: symbol]: MemoryNonceCacheProvider | undefined };
  return (registry[DEFAULT_STORE] ??= new MemoryNonceCacheProvider());
}

/**
 * A store of used nonces as one server sees it: each nonce is kept under the server's DID, so no
 * other server's use of it spends it here. `store` must have an atomic `consume()`.
 */
export class ServerNonces extends NonceCacheProvider {
  constructor(private readonly store: NonceCacheProvider, private readonly serverDid: string) {
    super();
  }
  /** A DID holds no space, so no two servers' nonces are kept under one key. */
  private key(nonce: string): string {
    return `${this.serverDid} ${nonce}`;
  }
  override consume(nonce: string, ttlSeconds: number, agentDid?: string): Promise<boolean> {
    return this.store.consume!(this.key(nonce), ttlSeconds, agentDid);
  }
  has(nonce: string, agentDid?: string): Promise<boolean> {
    return this.store.has(this.key(nonce), agentDid);
  }
  add(nonce: string, ttlSeconds: number, agentDid?: string): Promise<void> {
    return this.store.add(this.key(nonce), ttlSeconds, agentDid);
  }
  cleanup(): Promise<void> {
    return this.store.cleanup();
  }
  destroy(): Promise<void> {
    return this.store.destroy();
  }
}
