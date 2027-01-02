/**
 * Bounds how many pieces of work run at once.
 *
 * The function it gives back runs `work` right away while fewer than `most` run, and otherwise in its
 * turn: first come, first served. What `work` answers or rejects with comes through, and frees its place.
 */
export function atMost(most: number): <T>(work: () => Promise<T>) => Promise<T> {
  let running = 0;
  const waiting: Array<() => void> = [];
  return async (work) => {
    if (running < most) running += 1;
    else await new Promise<void>((resolve) => waiting.push(resolve));
    try {
      return await work();
    } finally {
      // The place goes straight to the next in line, so that nobody who comes meanwhile takes it.
      const next = waiting.shift();
      if (next === undefined) running -= 1;
      else next();
    }
  };
}
