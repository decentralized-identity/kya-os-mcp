/**
 * The address on the person's own machine at which an agent takes the one-time code: what a browser
 * sent there by the wallet's page brings, over real sockets, and what anything else gets.
 */
import { request as httpRequest } from 'node:http';
import { connect } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { openLoopback, type Loopback } from '../loopback.js';

const ID = 'AAAAAAAAAAAAAAAAAAAAAAAA';
const OTHER = 'BBBBBBBBBBBBBBBBBBBBBBBB';

const open: Loopback[] = [];
const aLoopback = async (): Promise<Loopback> => {
  const loopback = await openLoopback();
  open.push(loopback);
  return loopback;
};
afterEach(async () => {
  await Promise.all(open.splice(0).map((loopback) => loopback.close()));
});

/** Ask `url` as a browser does, with what a case changes of the request. */
const ask = (url: string, { method = 'GET', host }: { method?: string; host?: string } = {}) =>
  new Promise<{ status: number; headers: Record<string, unknown>; body: string }>((resolve, reject) => {
    const sent = httpRequest(url, { method, agent: false, ...(host === undefined ? {} : { headers: { host } }) }, (response) => {
      let body = '';
      response.setEncoding('utf8').on('data', (text: string) => { body += text; });
      response.on('end', () => resolve({ status: response.statusCode!, headers: response.headers, body }));
    });
    sent.on('error', reject).end();
  });
/** What `promise` has come to by now, or that it waits. */
const soFar = (promise: Promise<unknown>) => Promise.race([promise, new Promise((resolve) => setTimeout(() => resolve('waits'), 20))]);

describe('openLoopback', () => {
  it('opens at 127.0.0.1, at a path nobody can guess, another each time', async () => {
    const [one, two] = [await aLoopback(), await aLoopback()];
    for (const { address } of [one, two]) expect(address).toMatch(/^http:\/\/127\.0\.0\.1:[0-9]+\/[A-Za-z0-9_-]{22}$/);
    expect(new URL(one.address).pathname).not.toBe(new URL(two.address).pathname);
  });

  it('gives the code the browser brings, and tells the person they may close the page', async () => {
    const loopback = await aLoopback();
    const back = loopback.returnFor(ID);
    const page = await ask(`${loopback.address}?request=${ID}&code=K7M2X9QD`);
    expect(await back).toEqual({ state: 'approved', code: 'K7M2X9QD' });
    expect(page).toMatchObject({
      status: 200,
      headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' },
    });
    expect(page.body).toMatch(/close this page/);
    expect(page.body).not.toContain('K7M2X9QD');
  });

  it('gives a return to everyone who waits for it', async () => {
    const loopback = await aLoopback();
    const both = Promise.all([loopback.returnFor(ID), loopback.returnFor(ID)]);
    await ask(`${loopback.address}?request=${ID}&code=K7M2X9QD`);
    expect(await both).toEqual([{ state: 'approved', code: 'K7M2X9QD' }, { state: 'approved', code: 'K7M2X9QD' }]);
  });

  it('gives a refusal', async () => {
    const loopback = await aLoopback();
    const back = loopback.returnFor(ID);
    await ask(`${loopback.address}?request=${ID}&state=declined`);
    expect(await back).toEqual({ state: 'declined' });
  });

  it('keeps a return that came before anyone waited, and tells two requests apart', async () => {
    const loopback = await aLoopback();
    const other = loopback.returnFor(OTHER);
    await ask(`${loopback.address}?request=${ID}&code=K7M2X9QD`);
    expect(await loopback.returnFor(ID)).toEqual({ state: 'approved', code: 'K7M2X9QD' });
    expect(await soFar(other)).toBe('waits');
    await ask(`${loopback.address}?request=${OTHER}&code=AAAAAAAA`);
    expect(await other).toEqual({ state: 'approved', code: 'AAAAAAAA' });
  });

  it('takes the latest code, as the person may ask the wallet for a new one', async () => {
    const loopback = await aLoopback();
    await ask(`${loopback.address}?request=${ID}&code=K7M2X9QD`);
    await ask(`${loopback.address}?request=${ID}&code=AAAAAAAA`);
    expect(await loopback.returnFor(ID)).toEqual({ state: 'approved', code: 'AAAAAAAA' });
  });

  it.each<[string, (address: string) => [string, { method?: string; host?: string }?]]>([
    ['another path', (address) => [`${new URL(address).origin}/?request=${ID}&code=K7M2X9QD`]],
    ['a longer path', (address) => [`${address}/a?request=${ID}&code=K7M2X9QD`]],
    ['no request', (address) => [`${address}?code=K7M2X9QD`]],
    ['no code', (address) => [`${address}?request=${ID}`]],
    ['a code that is none', (address) => [`${address}?request=${ID}&code=K7M2`]],
    ['another state', (address) => [`${address}?request=${ID}&state=approved`]],
    ['a POST', (address) => [`${address}?request=${ID}&code=K7M2X9QD`, { method: 'POST' }]],
    ['a host name made to resolve here', (address) => [`${address}?request=${ID}&code=K7M2X9QD`, { host: `rebound.example:${new URL(address).port}` }]],
  ])('answers 404 to %s, and gives nothing', async (_what, made) => {
    const loopback = await aLoopback();
    const back = loopback.returnFor(ID);
    expect((await ask(...made(loopback.address))).status).toBe(404);
    expect(await soFar(back)).toBe('waits');
  });

  it('keeps few returns that nobody waits for', async () => {
    const loopback = await aLoopback();
    const ids = Array.from({ length: 17 }, (_, n) => `${ID.slice(0, 22)}${String(n).padStart(2, '0')}`);
    for (const id of ids) await ask(`${loopback.address}?request=${id}&code=K7M2X9QD`);
    expect(await soFar(loopback.returnFor(ids[0]!))).toBe('waits');
    expect(await soFar(loopback.returnFor(ids[16]!))).toEqual({ state: 'approved', code: 'K7M2X9QD' });
  });

  it('listens at 127.0.0.1 alone, and holds no process open', async () => {
    const holding = () => process.getActiveResourcesInfo().filter((resource) => resource === 'TCPServerWrap').length;
    const before = holding();
    const loopback = await aLoopback();
    expect(holding()).toBe(before);
    await expect(ask(loopback.address.replace('127.0.0.1', '[::1]'))).rejects.toThrow();
  });

  it('closes at once, whoever is connected', async () => {
    const loopback = await aLoopback();
    const { port } = new URL(loopback.address);
    const half = connect(Number(port), '127.0.0.1');
    half.on('error', () => undefined);
    await new Promise<void>((resolve) => half.write('GET / HTTP/1.1\r\n', () => resolve()));
    await ask(loopback.address);
    const closed = loopback.close().then(() => 'closed');
    expect(await Promise.race([closed, new Promise((resolve) => setTimeout(() => resolve('still open'), 1000))])).toBe('closed');
    half.destroy();
  });

  it('answers nobody once it is closed', async () => {
    const loopback = await aLoopback();
    await loopback.close();
    await expect(ask(loopback.address)).rejects.toThrow(/ECONNREFUSED/);
  });
});
