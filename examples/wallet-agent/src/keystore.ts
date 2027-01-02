/**
 * What the agent keeps from one start to the next: its key, and the grants made out to that key. They
 * are in the operating system's own keystore, which `@napi-rs/keyring` finds: the login keychain on
 * macOS, the Credential Manager on Windows, and on Linux the Secret Service (GNOME Keyring or KWallet)
 * or else the kernel's keyring. The key is never in a file or an environment variable, where a backup,
 * a commit or a program that reads files would find it.
 */
import { generateIdentity, type CryptoProvider, type KyaOsIdentityConfig } from '@kya-os/mcp';
import type { GrantAgent, HeldGrant } from '@kya-os/mcp/agent';

/** The name the entries stand under in the keystore. */
export const SERVICE = 'KYA-OS wallet agent example';

/** Gives the entry of a name. The tests have one in memory. */
export type Keystore = (name: string) => {
  /** Its text, or null where there is no such entry. */
  getPassword(): Promise<string | null>;
  setPassword(text: string): Promise<void>;
  /** Whether there was one to delete. */
  deleteCredential(): Promise<boolean>;
};

/** The operating system's keystore, or undefined on a system that `@napi-rs/keyring` has none for. */
export async function systemKeystore(): Promise<Keystore | undefined> {
  const keyring = await import('@napi-rs/keyring').catch(() => undefined);
  return keyring && ((name) => new keyring.AsyncEntry(SERVICE, name));
}

/** What the agent starts with, and how it keeps what it comes to hold. */
export interface Kept {
  readonly identity: KyaOsIdentityConfig;
  /** Whether the key was made at this start or an earlier one, or is in memory alone because the computer has no keystore. */
  readonly key: 'new' | 'as before' | 'in memory';
  readonly grants: readonly HeldGrant[];
  readonly issuer?: string;
  /** Keeps the grants the agent holds now, and whose they are, where that has changed. */
  keep(agent: Pick<GrantAgent<unknown>, 'grants' | 'issuer'>): Promise<void>;
}

/** An entry of the keystore is not what this agent wrote there. */
export class KeystoreError extends Error {}

// <kept>
/** The agent's key from the keystore, or a new one that the keystore then keeps, with the grants made out to it. */
export async function openKept(crypto: CryptoProvider, keystore: Keystore | undefined): Promise<Kept> {
  try {
    if (keystore !== undefined) {
      const before = await keystore('key').getPassword();
      const identity = before === null ? await newKeyIn(keystore, crypto) : identityIn(before);
      return { identity, key: before === null ? 'new' : 'as before', ...(await grantsOf(keystore, identity.did)) };
    }
  } catch (error) {
    if (error instanceof KeystoreError) throw error;
  }
  // There is no keystore, or it is locked. The key stays in memory: a file is no place for it.
  return { identity: await generateIdentity(crypto), key: 'in memory', grants: [], keep: async () => undefined };
}
// </kept>

/** Has the keystore keep a new key. The key is the one it then holds, so two agents that start at once are one agent. */
async function newKeyIn(store: Keystore, crypto: CryptoProvider): Promise<KyaOsIdentityConfig> {
  await store('key').setPassword(JSON.stringify(await generateIdentity(crypto)));
  return identityIn((await store('key').getPassword()) ?? '');
}

function identityIn(text: string): KyaOsIdentityConfig {
  try {
    const { did, kid, privateKey, publicKey } = JSON.parse(text) as KyaOsIdentityConfig;
    if ([did, kid, privateKey, publicKey].every((part) => typeof part === 'string')) return { did, kid, privateKey, publicKey };
  } catch {
    // Not JSON.
  }
  throw new KeystoreError(`The entry "key" of "${SERVICE}" in this computer's keystore is not an agent's key`);
}

/** The grants kept for the agent `did`, and the way to keep them. */
async function grantsOf(store: Keystore, did: string): Promise<Pick<Kept, 'grants' | 'issuer' | 'keep'>> {
  let last = await readParts(store, 'grants');
  return {
    ...grantsIn(last, did),
    async keep({ grants, issuer }) {
      const now = grants.length === 0 && issuer === undefined ? '' : JSON.stringify({ did, issuer, grants });
      if (now === last) return;
      last = now;
      // A keystore that does not take them costs the person one more approval, at the next start.
      await writeParts(store, 'grants', now).catch(() => undefined);
    },
  };
}

/** The grants in `text`, where it is whole and they are the agent's. A new key has none of the grants of the one before it. */
function grantsIn(text: string, did: string): Pick<Kept, 'grants' | 'issuer'> {
  try {
    const kept = JSON.parse(text) as Pick<Kept, 'grants' | 'issuer'> & { did: string };
    if (kept.did === did) return { grants: kept.grants, issuer: kept.issuer };
  } catch {
    // Cut short, or none.
  }
  return { grants: [] };
}

/** Deletes the agent's key and its grants, so that the next start makes a new agent. */
export async function forget(store: Keystore): Promise<void> {
  await store('key').deleteCredential();
  await writeParts(store, 'grants', '');
}

/** The most characters in one entry, since Windows takes 2,560 bytes at two a character. A longer text goes over several, numbered from 1. */
const PART = 1_200;

async function readParts(store: Keystore, name: string): Promise<string> {
  let text = '';
  for (let at = 1; ; at += 1) {
    const part = await store(`${name} ${at}`).getPassword();
    if (part === null) return text;
    text += part;
  }
}

async function writeParts(store: Keystore, name: string, text: string): Promise<void> {
  let at = 1;
  for (; (at - 1) * PART < text.length; at += 1) await store(`${name} ${at}`).setPassword(text.slice((at - 1) * PART, at * PART));
  // What an earlier, longer text left.
  while (await store(`${name} ${at}`).deleteCredential()) at += 1;
}
