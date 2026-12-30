/** Work that runs at most so many at once, in the order it came (`../at-most.ts`). */
import { describe, expect, it } from 'vitest';
import { atMost } from '../at-most.js';

/** Work that starts when it is let in and ends when the case says so. */
function works(count: number, line: ReturnType<typeof atMost>) {
  const started: number[] = [];
  const end: Array<(error?: Error) => void> = [];
  const all = Array.from({ length: count }, (_, n) =>
    line(() => {
      started.push(n);
      return new Promise<number>((resolve, reject) => {
        end[n] = (error) => (error ? reject(error) : resolve(n));
      });
    }));
  return { started, end, all };
}
const settle = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0));

describe('atMost', () => {
  it('runs so many at once, and the others in the order they came', async () => {
    const { started, end, all } = works(5, atMost(2));
    await settle();
    expect(started).toEqual([0, 1]);
    end[1]!();
    await settle();
    expect(started).toEqual([0, 1, 2]);
    end[0]!();
    end[2]!();
    await settle();
    expect(started).toEqual([0, 1, 2, 3, 4]);
    end[3]!();
    end[4]!();
    expect(await Promise.all(all)).toEqual([0, 1, 2, 3, 4]);
  });

  it('gives the place of work that failed to the next, and lets the failure through', async () => {
    const { started, end, all } = works(2, atMost(1));
    await settle();
    end[0]!(new Error('no'));
    await expect(all[0]).rejects.toThrow('no');
    await settle();
    expect(started).toEqual([0, 1]);
    end[1]!();
    expect(await all[1]).toBe(1);
  });

  it('holds its bound for work that comes as a place is handed on, and lets work in again once all is done', async () => {
    const line = atMost(1);
    let running = 0;
    let most = 0;
    const one = (): Promise<void> => line(async () => {
      most = Math.max(most, ++running);
      await settle();
      running -= 1;
    });
    await Promise.all([one().then(one), one().then(one), one()]);
    await one();
    expect(most).toBe(1);
  });
});
