/**
 * The connections the log was told of once, by the Finished message of their handshakes: 1024 of
 * them, the one asked of longest ago forgotten first, never all at once; and a socket that answers
 * no Finished, or an empty one, by its object. A file of its own, so that the memory starts empty.
 */
import { describe, expect, it } from 'vitest';
import { REMEMBERED_HANDSHAKES, firstAskOf, type TlsPeer } from '../x509-peer.js';

/** The socket of the connection numbered `handshake`: its Finished message is its own. */
function socketOf(handshake: number): TlsPeer {
  const finished = Buffer.alloc(12);
  finished.writeUInt32BE(handshake);
  finished.writeUInt32BE(0xfeedface, 8);
  return { getPeerCertificate: () => ({}), getFinished: () => finished };
}

describe('the handshakes asked of', () => {
  it('are remembered for 1024 of them, the one asked of longest ago forgotten first, never all at once', () => {
    expect(REMEMBERED_HANDSHAKES).toBe(1024);
    const asked = (handshake: number): boolean => firstAskOf(socketOf(handshake));
    for (let handshake = 1; handshake <= 1024; handshake += 1) expect(asked(handshake)).toBe(true);
    // Remembered while the memory holds 1024, by the handshake, whatever socket object asks.
    expect(asked(1)).toBe(false);
    expect(asked(1024)).toBe(false);
    // The 1025th takes the place of the first, and of no other.
    expect(asked(1025)).toBe(true);
    expect(asked(2)).toBe(false);
    expect(asked(1)).toBe(true);
  });

  it.each([
    ['answers no Finished', undefined],
    ['answers an empty Finished', Buffer.alloc(0)],
  ])('tell a socket that %s apart by its object', (_name, finished) => {
    const socket = (): TlsPeer => ({ getPeerCertificate: () => ({}), getFinished: () => finished });
    const [one, other] = [socket(), socket()];
    expect([firstAskOf(one), firstAskOf(other)]).toEqual([true, true]);
    expect([firstAskOf(one), firstAskOf(other)]).toEqual([false, false]);
  });
});
