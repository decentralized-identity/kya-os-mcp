import { describe, expect, it, vi } from 'vitest';
import { isBoundedDocument } from '../../../utils/bounded-document.js';
import { documentDigest, sha256Digest, verifyAgentDeployment } from '../index.js';
import { parseDateTime } from '../../../utils/rfc3339.js';
import { InstantSchema, MAX_DOCUMENT_DEPTH, MAX_DOCUMENT_WEIGHT, StatusEntrySchema, StatusListEntrySchema } from '../signed-document.js';
import { T0, resigned, world } from './helpers/deployment.js';
import { coded } from '../../../utils/refusal.js';

describe('a clock that gives no instant', () => {
  // Every comparison with NaN is false, so a window held to it never closes; a date made of a
  // number past the range of dates is invalid. Neither is an instant, and the fault is the clock's.
  const NO_INSTANT = [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 1e300, -1e300, 8.64e15 + 1, 'now'];

  it.each(NO_INSTANT)('puts no deployment inside its window at %s, and blames the clock', async (instant) => {
    const { options, deploy } = await world();
    const now = (): number => instant as number;
    expect(await verifyAgentDeployment(await deploy(), { ...options, now })).toEqual({ ok: false, reason: 'clock', ...coded('runtime_error') });
    expect(await verifyAgentDeployment(await deploy({ validUntil: T0 + 60_000 }), { ...options, now })).toEqual({ ok: false, reason: 'clock', ...coded('runtime_error') });
    // One that ran out two hours ago is not let back in.
    expect(await verifyAgentDeployment(await deploy({ validFrom: T0 - 10_800_000, validUntil: T0 - 7_200_000 }), { ...options, now })).toEqual({
      ok: false,
      reason: 'clock',
      ...coded('runtime_error'),
    });
  });

  it('holds a window to the furthest instant a date can hold', async () => {
    const { options, deploy } = await world();
    const now = (): number => 8.64e15;
    expect((await verifyAgentDeployment(await deploy(), { ...options, now })).ok).toBe(true);
    expect(await verifyAgentDeployment(await deploy({ validUntil: T0 + 60_000 }), { ...options, now })).toMatchObject({ ok: false, reason: 'expired' });
  });
});

describe('the digest that names a deployment credential', () => {
  it('is over the document as it was received, members no schema names included', async () => {
    const { acme, options, deploy } = await world();
    const plain = await deploy({ id: 'urn:uuid:5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b' });
    const noted = await resigned(plain, acme.signer, (c) => (c.note = 'for the batch planner'));
    const read = await verifyAgentDeployment(plain, options);
    const readNoted = await verifyAgentDeployment(noted, options);
    if (!read.ok || !readNoted.ok) throw new Error('both verify');
    expect(read.deployment.digest).toBe(await documentDigest(plain));
    expect(readNoted.deployment.digest).toBe(await documentDigest(noted));
    expect(readNoted.deployment.digest).not.toBe(read.deployment.digest);
  });

  it('is the same whatever order the members of the document arrived in', async () => {
    const { options, deploy } = await world();
    const credential = await deploy();
    const backwards = Object.fromEntries(Object.entries(credential).reverse());
    expect(Object.keys(backwards)).not.toEqual(Object.keys(credential));
    const read = await verifyAgentDeployment(credential, options);
    expect(await verifyAgentDeployment(backwards, options)).toEqual(read);
    expect(read.ok).toBe(true);
  });
});

describe('a digest as this module writes it', () => {
  const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);

  it('is `sha256:` and 64 lowercase hex characters', async () => {
    expect(await sha256Digest(bytes('abc'))).toBe('sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(await sha256Digest(new Uint8Array())).toBe('sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  });

  it('names a document by its canonical form: the order of its members changes nothing, and any of them does', async () => {
    expect(await documentDigest({ a: 1 })).toBe(await sha256Digest(bytes('{"a":1}')));
    expect(await documentDigest({ b: { d: 'x', c: [1, 2] }, a: 1 })).toBe(await sha256Digest(bytes('{"a":1,"b":{"c":[1,2],"d":"x"}}')));
    expect(await documentDigest({ a: 1, b: { c: [1, 2], d: 'x' } })).toBe(await documentDigest({ b: { d: 'x', c: [1, 2] }, a: 1 }));
    expect(await documentDigest({ a: 1, b: { c: [2, 1], d: 'x' } })).not.toBe(await documentDigest({ a: 1, b: { c: [1, 2], d: 'x' } }));
  });

  it.each<[string, unknown]>([
    ['half a surrogate pair', JSON.parse('"\\ud800"')],
    ['a number that is not finite', Number.NaN],
    ['an integer no two readers are sure to read alike', 2 ** 53],
    ['a member that is undefined', undefined],
  ])('has none for a document that holds %s, and says so by rejecting: asking never throws', async (_name, value) => {
    let answer: Promise<unknown> | undefined;
    expect(() => {
      answer = documentDigest({ value });
    }).not.toThrow();
    await expect(answer).rejects.toThrow();
  });
});

describe('a document with no canonical form', () => {
  // JSON can carry half a surrogate pair. The package's own signer refuses to sign over it, but a
  // signer that serialises loosely signs over it. Two parties are not sure to name such a document
  // by one digest, so it is refused whoever signed it, before its proof is looked at.
  const HALF_A_PAIR = JSON.parse('"\\ud800"') as string;
  /** A credential the accountable entity signed, carrying a member that has no canonical form. */
  const noForm = async (deploy: () => Promise<Record<string, unknown>>): Promise<Record<string, unknown>> => ({ ...(await deploy()), note: HALF_A_PAIR });

  it('cannot be signed by the package', async () => {
    const { acme, deploy } = await world();
    await expect(resigned(await deploy(), acme.signer, (c) => (c.note = HALF_A_PAIR))).rejects.toThrow(TypeError);
  });

  it('is not a deployment credential, though the accountable entity signed it', async () => {
    const { options, deploy } = await world();
    expect(await verifyAgentDeployment(await noForm(deploy), options)).toEqual({ ok: false, reason: 'malformed', ...coded('deployment_malformed') });
  });

  it('is refused before anyone is asked whose word it is', async () => {
    const { options, deploy } = await world();
    const accepted = vi.fn(options.accepted);
    const resolve = vi.fn(options.didResolver.resolve);
    const signed = await noForm(deploy);
    await verifyAgentDeployment(signed, { ...options, accepted, didResolver: { resolve } });
    expect(accepted).not.toHaveBeenCalled();
    expect(resolve).not.toHaveBeenCalled();
  });
});

describe('what is worth checking at all', () => {
  /** `levels` objects, or arrays, one inside the next: `nested(1)` is `{}`. */
  const nested = (levels: number, array = false): unknown => {
    let value: unknown = array ? [] : {};
    for (let level = 1; level < levels; level += 1) value = array ? [value] : { a: value };
    return value;
  };

  it('holds a validity window to its edges and the tolerance, to the millisecond, by the library window rule', async () => {
    const { options, deploy } = await world();
    const at = { ...options, now: (): number => T0, clockToleranceSec: 5 };
    expect((await verifyAgentDeployment(await deploy({ validFrom: T0 + 5000 }), at)).ok).toBe(true);
    expect(await verifyAgentDeployment(await deploy({ validFrom: T0 + 5001 }), at)).toMatchObject({ ok: false, reason: 'not-yet-valid' });
    expect((await verifyAgentDeployment(await deploy({ validFrom: T0 - 60_000, validUntil: T0 - 5000 }), at)).ok).toBe(true);
    expect(await verifyAgentDeployment(await deploy({ validFrom: T0 - 60_000, validUntil: T0 - 5001 }), at)).toMatchObject({ ok: false, reason: 'expired' });
  });

  it('reads a start finer than a millisecond as the millisecond after it, and an end as the millisecond before it, so it never admits a clock outside the window', async () => {
    const { acme, options, deploy } = await world();
    const at = { ...options, now: (): number => T0, clockToleranceSec: 0 };
    const windowed = async (validFrom: string, validUntil?: string): Promise<Record<string, unknown>> =>
      resigned(await deploy(), acme.signer, (unsigned) => {
        unsigned.validFrom = validFrom;
        if (validUntil === undefined) delete unsigned.validUntil;
        else unsigned.validUntil = validUntil;
      });
    // T0 is 09:00:00.000: a start half a millisecond, or a nanosecond, after it has not come.
    expect(await verifyAgentDeployment(await windowed('2026-11-12T09:00:00.0005Z'), at)).toEqual({ ok: false, reason: 'not-yet-valid', ...coded('deployment_not_yet_valid') });
    expect(await verifyAgentDeployment(await windowed('2026-11-12T09:00:00.000000001Z'), at)).toEqual({ ok: false, reason: 'not-yet-valid', ...coded('deployment_not_yet_valid') });
    // An end half a millisecond before it has passed.
    expect(await verifyAgentDeployment(await windowed('2026-11-12T08:00:00Z', '2026-11-12T08:59:59.9995Z'), at)).toEqual({ ok: false, reason: 'expired', ...coded('deployment_expired') });
    // Bounds on the millisecond, and an end a fraction after it, hold it, each inclusive.
    expect((await verifyAgentDeployment(await windowed('2026-11-12T09:00:00.000Z', '2026-11-12T09:00:00.000Z'), at)).ok).toBe(true);
    expect((await verifyAgentDeployment(await windowed('2026-11-12T08:59:59.9995Z', '2026-11-12T09:00:00.0005Z'), at)).ok).toBe(true);
  });

  it('checks a deployment credential nested as deep as one may be, the credential itself the first', async () => {
    const { acme, options, deploy } = await world();
    for (const array of [false, true]) {
      const deepest = await resigned(await deploy(), acme.signer, (c) => (c.extra = nested(MAX_DOCUMENT_DEPTH - 1, array)));
      expect((await verifyAgentDeployment(deepest, options)).ok).toBe(true);
    }
  });

  it('nests a deployment credential 32 levels deep and no deeper, the credential itself the first', async () => {
    const { acme, options, deploy } = await world();
    const deep = async (levels: number) => resigned(await deploy(), acme.signer, (c) => (c.extra = nested(levels - 1)));
    expect((await verifyAgentDeployment(await deep(32), options)).ok).toBe(true);
    expect(await verifyAgentDeployment(await deep(33), options)).toEqual({ ok: false, reason: 'malformed', ...coded('deployment_malformed') });
  });

  it('weighs a deployment credential to the bound: one as heavy as one may be goes on to its signature, and one a character heavier is refused before', async () => {
    const { options, deploy } = await world();
    const credential = await deploy();
    /** What a document weighs: the least bound the walk that bounds it finds it within. */
    const weightOf = (document: unknown): number => {
      let low = 0;
      let high = 2 * MAX_DOCUMENT_WEIGHT;
      while (low < high) {
        const middle = Math.floor((low + high) / 2);
        if (isBoundedDocument(document, middle, MAX_DOCUMENT_DEPTH)) high = middle;
        else low = middle + 1;
      }
      return low;
    };
    // A note of n characters weighs n, and its name five more. Added after the signing, it leaves
    // the proof as it was, and breaks it.
    const noted = (length: number): Record<string, unknown> => ({ ...credential, note: 'x'.repeat(length) });
    expect(MAX_DOCUMENT_WEIGHT).toBe(65_536);
    const fill = MAX_DOCUMENT_WEIGHT - weightOf(credential) - 5;
    expect(weightOf(noted(fill))).toBe(MAX_DOCUMENT_WEIGHT);
    expect(await verifyAgentDeployment(noted(fill), options)).toEqual({ ok: false, reason: 'signature', ...coded('invalid_proof') });
    expect(await verifyAgentDeployment(noted(fill + 1), options)).toEqual({ ok: false, reason: 'malformed', ...coded('deployment_malformed') });
  });

  // One level, or one character, past the bound is refused for that, before anyone asks whose signature it bears.
  it.each<[string, () => unknown]>([
    ['nested deeper than any is', () => nested(MAX_DOCUMENT_DEPTH)],
    ['padded past any size one has', () => 'x'.repeat(MAX_DOCUMENT_WEIGHT)],
  ])('refuses a deployment credential %s, and asks nobody about it', async (_name, extra) => {
    const { options, deploy } = await world();
    const accepted = vi.fn(options.accepted);
    const resolve = vi.fn(options.didResolver.resolve);
    const credential = { ...(await deploy()), extra: extra() };
    expect(await verifyAgentDeployment(credential, { ...options, accepted, didResolver: { resolve } })).toEqual({ ok: false, reason: 'malformed', ...coded('deployment_malformed') });
    expect(accepted).not.toHaveBeenCalled();
    expect(resolve).not.toHaveBeenCalled();
  });
});

describe('the dates of a signed document', () => {
  it.each<[string, string, boolean]>([
    ['a fraction of nine digits', '2026-11-12T09:00:00.123456789Z', true],
    ['a fraction of ten digits', '2026-11-12T09:00:00.1234567891Z', true],
    ['a date with an offset', '2026-11-12T10:00:00+01:00', true],
    ['a date with no zone', '2026-11-12T09:00:00', false],
    ['the 30th of February', '2026-02-30T09:00:00Z', false],
    ['hour 24', '2026-11-12T24:00:00Z', false],
  ])('take %s? %s', (_name, text, taken) => {
    expect(InstantSchema.safeParse(text).success).toBe(taken);
    expect(parseDateTime(text) !== undefined).toBe(taken);
  });
});

describe('a status entry of a workload credential', () => {
  const entry = { type: 'BitstringStatusListEntry', statusPurpose: 'suspension', statusListIndex: '7', statusListCredential: 'https://acme.example/status/1' };
  const messages = (count: number) => Array.from({ length: count }, (_unused, status) => ({ status: `0x${status}`, message: `status ${status}` }));

  it.each<[string, Record<string, unknown>, boolean]>([
    ['a suspension entry', entry, true],
    ['a revocation entry', { ...entry, statusPurpose: 'revocation' }, true],
    ['an entry of two bits with a message for each status', { ...entry, statusSize: 2, statusMessage: messages(4) }, true],
    ['an entry for a purpose a workload credential has none of', { ...entry, statusPurpose: 'message' }, false],
    ['an entry that states no purpose', { ...entry, statusPurpose: undefined }, false],
    ['an entry of two bits with no messages', { ...entry, statusSize: 2 }, false],
    ['an index that is not a canonical decimal', { ...entry, statusListIndex: '7.0' }, false],
  ])('is %s? %s: the card entry schema, held to the purposes of a workload', (_name, given, parses) => {
    expect(StatusEntrySchema.safeParse(given).success).toBe(parses);
  });

  it('refuses whatever the entry schema of a credential refuses', () => {
    for (const given of [{ ...entry, statusSize: 2 }, { ...entry, statusListIndex: '' }, { ...entry, type: 'StatusList2021Entry' }]) {
      expect(StatusListEntrySchema.safeParse(given).success).toBe(false);
      expect(StatusEntrySchema.safeParse(given).success).toBe(false);
    }
  });
});
