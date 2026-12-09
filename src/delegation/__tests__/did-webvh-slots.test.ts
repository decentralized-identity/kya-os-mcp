/**
 * The two lanes the process checks did:webvh logs in (SPEC.md §4.4.2): the DIDs no operator pins,
 * and the roots an operator pins, in slots kept back for them. Neither lane takes a slot, or a
 * place in the wait, from the other, each serves those that wait in it first come first, and each
 * holds a waiting resolution to its own deadline.
 */

import { afterEach, describe, expect, it } from 'vitest';
import {
  MAX_CONCURRENT_PINNED_WEBVH_VERIFICATIONS,
  MAX_CONCURRENT_WEBVH_VERIFICATIONS,
  MAX_WAITING_WEBVH_VERIFICATIONS,
  verificationSlot,
} from '../did-webvh-slots.js';

type Slot = Awaited<ReturnType<typeof verificationSlot>>;

/** The functions that free the slots given so far, the ones given to a waiting resolution included. */
const given: Array<() => void> = [];

/** Let every promise settled so far run what waits on it. */
const flush = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

/** Ask for a slot, of the pinned lane or the other, and keep what frees it once it is given. */
function ask(pinned: boolean, ms = 60_000): Promise<Slot> {
  const asked = verificationSlot(ms, pinned);
  void asked.then((slot) => {
    if (typeof slot === 'function') given.push(slot);
  });
  return asked;
}

/** Take every slot of a lane, and have `waiting` more resolutions wait in it; the promises of those that wait. */
async function fill(pinned: boolean, waiting: number): Promise<Array<Promise<Slot>>> {
  const slots = pinned ? MAX_CONCURRENT_PINNED_WEBVH_VERIFICATIONS : MAX_CONCURRENT_WEBVH_VERIFICATIONS;
  for (let index = 0; index < slots; index++) expect(typeof (await ask(pinned))).toBe('function');
  return Array.from({ length: waiting }, () => ask(pinned));
}

/** Whether `asked` has an answer yet. */
async function answered(asked: Promise<Slot>): Promise<boolean> {
  let settled = false;
  void asked.then(() => (settled = true));
  await flush();
  return settled;
}

afterEach(async () => {
  // Free every slot given, and each slot a waiting resolution is given as one comes free.
  while (given.length > 0) {
    given.pop()!();
    await flush();
  }
});

describe('the lanes did:webvh logs are checked in', () => {
  it('gives a pinned root a slot at once while every other slot is taken and as many others wait as may', async () => {
    const waiting = await fill(false, MAX_WAITING_WEBVH_VERIFICATIONS);
    expect(await ask(false)).toBe('busy');
    expect(typeof (await ask(true))).toBe('function');
    expect(await answered(waiting[0]!)).toBe(false);
  });

  it('counts no pinned root among the others that wait, and no other DID among the pinned roots that wait', async () => {
    await fill(true, MAX_WAITING_WEBVH_VERIFICATIONS);
    expect(await ask(true)).toBe('busy');
    for (let index = 0; index < MAX_CONCURRENT_WEBVH_VERIFICATIONS; index++) expect(typeof (await ask(false))).toBe('function');
    const waiting = ask(false);
    expect(await answered(waiting)).toBe(false);
  });

  it('hands a slot freed to the first waiting in its own lane, and keeps each lane in order', async () => {
    const order: string[] = [];
    const others = await fill(false, 3);
    const pinned = await fill(true, 2);
    others.forEach((asked, index) => void asked.then(() => order.push(`other ${index}`)));
    pinned.forEach((asked, index) => void asked.then(() => order.push(`pinned ${index}`)));
    // The slots taken first are at the front: the pinned lane's two were given last.
    const [freeOther] = given.splice(0, 1);
    const [freePinned] = given.splice(given.length - 1, 1);
    freePinned!();
    await flush();
    expect(order).toEqual(['pinned 0']);
    freeOther!();
    await flush();
    expect(order).toEqual(['pinned 0', 'other 0']);
    // Each slot given to one that waited goes, when freed, to the next that waits in the same lane.
    while (order.length < 5) {
      given.pop()!();
      await flush();
    }
    expect(order.filter((name) => name.startsWith('other'))).toEqual(['other 0', 'other 1', 'other 2']);
    expect(order.filter((name) => name.startsWith('pinned'))).toEqual(['pinned 0', 'pinned 1']);
  });

  it('holds a pinned root that waits to its own deadline, and gives its place to no one', async () => {
    await fill(true, 0);
    expect(await ask(true, 30)).toBe('late');
    const next = ask(true);
    expect(await answered(next)).toBe(false);
    given.pop()!();
    expect(typeof (await next)).toBe('function');
  });

  it('holds another DID that waits to its own deadline while the pinned lane is free', async () => {
    await fill(false, 0);
    expect(await ask(false, 30)).toBe('late');
    expect(typeof (await ask(true))).toBe('function');
  });
});
