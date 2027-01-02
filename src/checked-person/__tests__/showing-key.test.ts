/**
 * The key a showing is encrypted to (REFERENCE-IMPLEMENTATION.md, "Asking for a checked person"): made
 * from the server's identity and the request's id, so that any instance makes it again and none keeps it.
 */
import { createHash, createPrivateKey, hkdfSync, sign } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import { keyOf } from '../../__tests__/utils/delegation-credentials.js';
import type { AgentIdentity } from '../../providers/base.js';
import { openingKey, showingKey } from '../showing-key.js';

const ID = 'AAECAwQFBgcICQoLDA0ODxAR';
let server: AgentIdentity;

beforeAll(async () => {
  server = await keyOf('did:web:shop.example', 'key-1');
});

const seedOf = ({ privateKey }: AgentIdentity): Buffer => Buffer.from(privateKey, 'base64').subarray(0, 32);
const handleOf = (key: AgentIdentity, extractable: boolean): Promise<CryptoKey> =>
  crypto.subtle.importKey('pkcs8', Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seedOf(key)]), 'Ed25519', extractable, ['sign']);

/** The key by the steps the reference states, on Node's own crypto. */
function byHand(key: AgentIdentity, id: string): { x: string; y: string } {
  const identity = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seedOf(key)]), format: 'der', type: 'pkcs8' });
  const signature = sign(null, Buffer.concat([Buffer.from('org.kya-os/showing-key/1'), Buffer.from([0]), Buffer.from(id)]), identity);
  const okm = Buffer.from(hkdfSync('sha256', signature, Buffer.alloc(32), 'p256', 48));
  const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const d = ((BigInt(`0x${okm.toString('hex')}`) % (order - 1n)) + 1n).toString(16).padStart(64, '0');
  const der = Buffer.from(`3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420${d}`, 'hex');
  const { x, y } = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }).export({ format: 'jwk' }) as { x: string; y: string };
  return { x, y };
}

describe('showingKey', () => {
  it('is the bare public key the reference states, by its own steps', async () => {
    expect(await showingKey(server, ID)).toEqual({ kty: 'EC', crv: 'P-256', ...byHand(server, ID) });
  });

  it('is the same each time, and from a key handle that gives no bytes away', async () => {
    const first = await showingKey(server, ID);
    expect(await showingKey(server, ID)).toEqual(first);
    expect(await showingKey({ ...server, privateKey: await handleOf(server, false) }, ID)).toEqual(first);
  });

  it('differs with the request and with the identity', async () => {
    const seen = new Set<string>();
    for (const [key, id] of [[server, ID], [server, `${ID.slice(1)}A`], [await keyOf('did:web:shop.example', 'key-1'), ID]] as const) {
      seen.add((await showingKey(key, id)).x);
    }
    expect(seen.size).toBe(3);
  });

  it('refuses an identity whose signatures of one text differ, since no later call could open the showing', async () => {
    const real = crypto.subtle.sign.bind(crypto.subtle);
    let signed = 0;
    crypto.subtle.sign = async (...given: Parameters<typeof real>) => {
      const signature = new Uint8Array(await real(...given));
      signature[0]! ^= signed++;
      return signature.buffer as ArrayBuffer;
    };
    try {
      await expect(showingKey(server, ID)).rejects.toThrow(/same signature/);
    } finally {
      crypto.subtle.sign = real;
    }
  });
});

describe('openingKey', () => {
  it('agrees with what a wallet derives from the public key, and gives no bytes away', async () => {
    const opening = await openingKey(server, ID);
    expect(opening.extractable).toBe(false);
    const ephemeral = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])) as { privateKey: CryptoKey; publicKey: CryptoKey };
    const theirs = await crypto.subtle.importKey('jwk', { ...(await showingKey(server, ID)) }, { name: 'ECDH', namedCurve: 'P-256' }, true, []);
    const digest = async (pub: CryptoKey, priv: CryptoKey) =>
      createHash('sha256').update(Buffer.from(await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256))).digest('hex');
    expect(await digest(ephemeral.publicKey, opening) === (await digest(theirs, ephemeral.privateKey))).toBe(true);
  });
});
