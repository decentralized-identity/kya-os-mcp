import { describe, expect, it } from 'vitest';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { CryptoProviderAuditHasher, type AuditSigner } from '../crypto.js';
import {
  AuditCheckpointBuilder,
  MemoryAuditCheckpointStore,
  type AuditCheckpointStore,
} from '../checkpoint.js';
import { MemoryAuditJournal } from '../providers/memory-journal.js';
import type { AuditJournalProvider } from '../providers/journal.js';
import type {
  AuditLedgerRef,
  Digest,
  SignedAuditCheckpointV1,
  SignedAuditEntryV1,
} from '../types.js';

const hash = (character: string) => `sha256:${character.repeat(64)}` as Digest;
const ledger: AuditLedgerRef = {
  ledgerId: 'kya:tenant:prod:primary',
  ledgerEpochId: 'epoch_1',
};

class TestSigner implements AuditSigner {
  readonly ref = {
    did: 'did:key:zRecorder',
    kid: 'did:key:zRecorder#zRecorder',
    alg: 'EdDSA' as const,
  };
  async sign(payload: Uint8Array): Promise<string> {
    return `checkpoint.${Buffer.from(payload).toString('base64url')}.signature`;
  }
}

function entry(sequence: number): SignedAuditEntryV1 {
  const entryDigest = hash(String((sequence % 9) + 1));
  return {
    core: {
      schema: 'https://schema.kya-os.org/v1/protocol/audit/entry/v1.0.0',
      ...ledger,
      sequence: String(sequence),
      previousEntryDigest: sequence === 0 ? null : hash(String((sequence % 9) || 9)),
      recordedAt: 1_750_000_000_000 + sequence,
      recorder: new TestSigner().ref,
      eventDigest: hash('a'),
      event: {
        schema: 'https://schema.kya-os.org/v1/protocol/audit/event/v1.0.0',
        eventId: `evt_${sequence}`,
        eventType: sequence === 0 ? 'ledger.epoch.started' : 'tool.call.completed',
        eventVersion: '1.0.0',
        binding: 'urn:kya-os:audit-binding:mcp:2025-11-25',
        occurredAt: 1_750_000_000_000 + sequence,
        tenantRef: { kind: 'pairwise_did', did: 'did:key:zTenant' },
        source: {
          producer: { kind: 'pairwise_did', did: 'did:key:zProducer' },
          sourceId: 'source-1',
          sourceSequence: String(sequence),
        },
        action: { category: sequence === 0 ? 'ledger.epoch' : 'tool.call' },
        outcome: 'succeeded',
        evidence: [],
        details: sequence === 0
          ? { family: 'ledger', phase: 'epoch_started' }
          : { family: 'tool', phase: 'completed', attempt: '1' },
        privacy: { classification: 'internal', retentionClass: 'integrity-ledger' },
      },
      evidenceManifestDigest: hash('b'),
      integritySuite: 'KYA-AUDIT-JCS-SHA256-JWS-2026',
    },
    eventDigest: hash('a'),
    entryDigest,
    recorderReceipt: {
      core: {
        schema: 'https://schema.kya-os.org/v1/protocol/audit/receipt/v1.0.0',
        ...ledger,
        sequence: String(sequence),
        eventId: `evt_${sequence}`,
        entryDigest,
        previousEntryDigest: sequence === 0 ? null : hash(String((sequence % 9) || 9)),
        recordedAt: 1_750_000_000_000 + sequence,
        recorder: new TestSigner().ref,
        integritySuite: 'KYA-AUDIT-JCS-SHA256-JWS-2026',
      },
      jws: 'entry.signature',
    },
  };
}

async function append(journal: MemoryAuditJournal, value: SignedAuditEntryV1) {
  const expectedHead = await journal.getHead(ledger);
  await journal.compareAndAppend({
    ledger,
    expectedHead,
    entry: value,
    idempotencyKey: hash(String((Number(value.core.sequence) % 9) + 1)),
  });
}

describe('AuditCheckpointBuilder', () => {
  it('signs growing checkpoints and links them without mutating older checkpoints', async () => {
    const journal = new MemoryAuditJournal();
    await append(journal, entry(0));
    await append(journal, entry(1));
    const store = new MemoryAuditCheckpointStore();
    let now = 1_750_000_001_000;
    const builder = new AuditCheckpointBuilder({
      journal,
      store,
      signer: new TestSigner(),
      hasher: new CryptoProviderAuditHasher(new NodeCryptoProvider()),
      clock: { now: () => now++ },
    });

    const first = await builder.createCheckpoint(ledger);
    await append(journal, entry(2));
    const second = await builder.createCheckpoint(ledger);

    expect(first.core.treeSize).toBe('2');
    expect(first.core.previousCheckpointDigest).toBeNull();
    expect(second.core.treeSize).toBe('3');
    expect(second.core.previousCheckpointDigest).toBe(first.checkpointDigest);
    expect(first).toEqual(await store.getByTreeSize(ledger, '2'));
    expect(second.jws).toMatch(/^checkpoint\./);
  });

  it('detects a same-size journal content fork instead of returning the stale checkpoint', async () => {
    const journal = new MemoryAuditJournal();
    await append(journal, entry(0));
    await append(journal, entry(1));
    let forked = false;
    const forkableJournal: AuditJournalProvider = {
      capabilities: journal.capabilities,
      getHead: (input) => journal.getHead(input),
      getByIdempotencyKey: (ledgerId, key) => journal.getByIdempotencyKey(ledgerId, key),
      compareAndAppend: (input) => journal.compareAndAppend(input),
      readRange: async function* (input) {
        for await (const value of journal.readRange(input)) {
          yield forked && value.core.sequence === '0'
            ? { ...value, entryDigest: hash('f') }
            : value;
        }
      },
    };
    const builder = new AuditCheckpointBuilder({
      journal: forkableJournal,
      store: new MemoryAuditCheckpointStore(),
      signer: new TestSigner(),
      hasher: new CryptoProviderAuditHasher(new NodeCryptoProvider()),
      clock: { now: () => 1_750_000_002_000 },
    });
    await builder.createCheckpoint(ledger);

    forked = true;
    await expect(builder.createCheckpoint(ledger)).rejects.toMatchObject({
      code: 'AUDIT_CHECKPOINT_CONFLICT',
    });
  });

  it('returns inclusion and consistency proofs that verify against checkpoints', async () => {
    const journal = new MemoryAuditJournal();
    for (let sequence = 0; sequence < 6; sequence += 1) await append(journal, entry(sequence));
    const builder = new AuditCheckpointBuilder({
      journal,
      store: new MemoryAuditCheckpointStore(),
      signer: new TestSigner(),
      hasher: new CryptoProviderAuditHasher(new NodeCryptoProvider()),
      clock: { now: () => 1_750_000_001_000 },
    });
    const checkpoint = await builder.createCheckpoint(ledger);
    const inclusion = await builder.inclusionProof(ledger, '3', checkpoint);
    const consistency = await builder.consistencyProof(ledger, '3', checkpoint);

    await expect(builder.verifyInclusion(entry(3).entryDigest, checkpoint, inclusion))
      .resolves.toBe(true);
    const oldRoot = await builder.rootForRange(ledger, '3');
    await expect(builder.verifyConsistency({
      oldTreeSize: '3',
      oldRoot,
      checkpoint,
      proof: consistency,
    })).resolves.toBe(true);
  });

  it('emits checkpoint lifecycle callbacks only after the described snapshot is signed', async () => {
    const journal = new MemoryAuditJournal();
    await append(journal, entry(0));
    let callbackTreeSize: string | undefined;
    const builder = new AuditCheckpointBuilder({
      journal,
      store: new MemoryAuditCheckpointStore(),
      signer: new TestSigner(),
      hasher: new CryptoProviderAuditHasher(new NodeCryptoProvider()),
      clock: { now: () => 1_750_000_001_000 },
      onCheckpointCreated: async (checkpoint) => {
        callbackTreeSize = checkpoint.core.treeSize;
        await append(journal, entry(1));
      },
    });

    const checkpoint = await builder.createCheckpoint(ledger);
    expect(checkpoint.core.treeSize).toBe('1');
    expect(callbackTreeSize).toBe('1');
    expect((await builder.createCheckpoint(ledger)).core.treeSize).toBe('2');
  });

  it('makes checkpoint publication idempotent and detects a conflicting root at one size', async () => {
    const journal = new MemoryAuditJournal();
    await append(journal, entry(0));
    const store = new MemoryAuditCheckpointStore();
    const builder = new AuditCheckpointBuilder({
      journal,
      store,
      signer: new TestSigner(),
      hasher: new CryptoProviderAuditHasher(new NodeCryptoProvider()),
      clock: { now: () => 1_750_000_001_000 },
    });
    const checkpoint = await builder.createCheckpoint(ledger);

    expect((await store.putIfAbsent(checkpoint)).kind).toBe('existing');
    const conflicting = structuredClone(checkpoint);
    conflicting.checkpointDigest = hash('f');
    expect(await store.putIfAbsent(conflicting)).toEqual({
      kind: 'conflict',
      checkpoint,
    });
    expect(await store.getLatest(ledger)).toEqual(checkpoint);
  });

  it('rejects empty epochs, checkpoint rollback, invalid decimals, and unsafe proof sizes', async () => {
    const hasher = new CryptoProviderAuditHasher(new NodeCryptoProvider());
    const emptyBuilder = new AuditCheckpointBuilder({
      journal: new MemoryAuditJournal(),
      store: new MemoryAuditCheckpointStore(),
      signer: new TestSigner(),
      hasher,
    });
    await expect(emptyBuilder.createCheckpoint(ledger)).rejects.toMatchObject({
      code: 'AUDIT_CHECKPOINT_INVALID',
    });

    const largerJournal = new MemoryAuditJournal();
    await append(largerJournal, entry(0));
    await append(largerJournal, entry(1));
    const store = new MemoryAuditCheckpointStore();
    const largerBuilder = new AuditCheckpointBuilder({
      journal: largerJournal, store, signer: new TestSigner(), hasher,
    });
    const largerCheckpoint = await largerBuilder.createCheckpoint(ledger);

    const smallerJournal = new MemoryAuditJournal();
    await append(smallerJournal, entry(0));
    const smallerBuilder = new AuditCheckpointBuilder({
      journal: smallerJournal, store, signer: new TestSigner(), hasher,
    });
    await expect(smallerBuilder.createCheckpoint(ledger)).rejects.toMatchObject({
      code: 'AUDIT_CHECKPOINT_ROLLBACK',
    });
    await expect(
      largerBuilder.consistencyProof(ledger, '-1', largerCheckpoint),
    ).rejects.toMatchObject({ code: 'AUDIT_CHECKPOINT_INVALID' });
    await expect(
      largerBuilder.consistencyProof(ledger, '9007199254740992', largerCheckpoint),
    ).rejects.toMatchObject({ code: 'AUDIT_CHECKPOINT_INVALID' });
  });

  it('fails closed for proof/range requests that do not match the signed checkpoint', async () => {
    const journal = new MemoryAuditJournal();
    await append(journal, entry(0));
    await append(journal, entry(1));
    const builder = new AuditCheckpointBuilder({
      journal,
      store: new MemoryAuditCheckpointStore(),
      signer: new TestSigner(),
      hasher: new CryptoProviderAuditHasher(new NodeCryptoProvider()),
    });
    const checkpoint = await builder.createCheckpoint(ledger);
    const inclusion = await builder.inclusionProof(ledger, '1', checkpoint);
    const consistency = await builder.consistencyProof(ledger, '1', checkpoint);

    await expect(builder.inclusionProof(ledger, '99', checkpoint)).rejects.toMatchObject({
      code: 'AUDIT_CHECKPOINT_INVALID',
    });
    await expect(builder.rootForRange(ledger, '0')).resolves.toMatch(/^sha256:/);
    await expect(builder.rootForRange(ledger, '3')).rejects.toMatchObject({
      code: 'AUDIT_CHECKPOINT_INVALID',
    });
    await expect(builder.verifyInclusion(entry(1).entryDigest, checkpoint, {
      ...inclusion,
      treeSize: '1',
    })).resolves.toBe(false);
    await expect(builder.verifyConsistency({
      oldTreeSize: '1',
      oldRoot: await builder.rootForRange(ledger, '1'),
      checkpoint,
      proof: { ...consistency, oldTreeSize: '0' },
    })).resolves.toBe(false);

    const wrongLedger = structuredClone(checkpoint);
    wrongLedger.core.ledgerEpochId = 'epoch_other';
    await expect(builder.inclusionProof(ledger, '1', wrongLedger)).rejects.toMatchObject({
      code: 'AUDIT_LEDGER_MISMATCH',
    });

    const wrongHead = structuredClone(checkpoint);
    wrongHead.core.headEntryDigest = hash('f');
    await expect(builder.inclusionProof(ledger, '1', wrongHead)).rejects.toMatchObject({
      code: 'AUDIT_CHECKPOINT_INVALID',
    });
  });

  it('rejects checkpoint-store conflicts and unstable or non-contiguous journal snapshots', async () => {
    const hasher = new CryptoProviderAuditHasher(new NodeCryptoProvider());
    const source = new MemoryAuditJournal();
    await append(source, entry(0));
    const existing = await new AuditCheckpointBuilder({
      journal: source,
      store: new MemoryAuditCheckpointStore(),
      signer: new TestSigner(),
      hasher,
    }).createCheckpoint(ledger);
    const conflictStore = {
      getLatest: async () => null,
      getByTreeSize: async () => null,
      putIfAbsent: async () => ({ kind: 'conflict' as const, checkpoint: existing }),
    };
    const conflictBuilder = new AuditCheckpointBuilder({
      journal: source, store: conflictStore, signer: new TestSigner(), hasher,
    });
    await expect(conflictBuilder.createCheckpoint(ledger)).rejects.toMatchObject({
      code: 'AUDIT_CHECKPOINT_CONFLICT',
    });

    const head = {
      ...ledger,
      sequence: '1',
      entryDigest: entry(1).entryDigest,
    };
    const journalWith = (
      values: SignedAuditEntryV1[],
    ): AuditJournalProvider => ({
      capabilities: {
        durability: 'ephemeral', atomicAppend: true, orderedRead: true,
      },
      getHead: async () => head,
      getByIdempotencyKey: async () => null,
      compareAndAppend: async () => ({ kind: 'head_conflict', actualHead: head }),
      readRange: async function* () {
        yield* values;
      },
    });
    const unstableBuilder = new AuditCheckpointBuilder({
      journal: journalWith([entry(0)]),
      store: new MemoryAuditCheckpointStore(),
      signer: new TestSigner(),
      hasher,
    });
    await expect(unstableBuilder.createCheckpoint(ledger)).rejects.toMatchObject({
      code: 'AUDIT_JOURNAL_FAILURE',
    });

    const nonContiguousBuilder = new AuditCheckpointBuilder({
      journal: journalWith([entry(1)]),
      store: new MemoryAuditCheckpointStore(),
      signer: new TestSigner(),
      hasher,
    });
    await expect(nonContiguousBuilder.createCheckpoint(ledger)).rejects.toMatchObject({
      code: 'AUDIT_JOURNAL_FAILURE',
    });
  });

  it('refuses to chain a larger checkpoint to a tree the grown journal no longer contains', async () => {
    const hasher = new CryptoProviderAuditHasher(new NodeCryptoProvider());
    const store = new MemoryAuditCheckpointStore();
    const original = new MemoryAuditJournal();
    for (let sequence = 0; sequence < 3; sequence += 1) await append(original, entry(sequence));
    const first = await new AuditCheckpointBuilder({
      journal: original, store, signer: new TestSigner(), hasher,
    }).createCheckpoint(ledger);

    // Restored or rewritten history: the same genesis, a different entry at
    // sequence 1, and more entries than the latest checkpoint covered.
    const rewritten = new MemoryAuditJournal();
    await append(rewritten, entry(0));
    await append(rewritten, { ...entry(1), entryDigest: hash('e') });
    for (let sequence = 2; sequence < 5; sequence += 1) await append(rewritten, entry(sequence));
    const builder = new AuditCheckpointBuilder({
      journal: rewritten, store, signer: new TestSigner(), hasher,
    });

    await expect(builder.createCheckpoint(ledger)).rejects.toMatchObject({
      code: 'AUDIT_CHECKPOINT_CONFLICT',
    });
    expect(await store.getLatest(ledger)).toEqual(first);
  });

  it('chains concurrent checkpoints in tree-size order instead of to a shared predecessor', async () => {
    const hasher = new CryptoProviderAuditHasher(new NodeCryptoProvider());
    const journal = new MemoryAuditJournal();
    for (let sequence = 0; sequence < 3; sequence += 1) await append(journal, entry(sequence));
    const inner = new MemoryAuditCheckpointStore();
    const base = await new AuditCheckpointBuilder({
      journal, store: inner, signer: new TestSigner(), hasher,
    }).createCheckpoint(ledger);

    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    let reachedLatest!: () => void;
    const reached = new Promise<void>((resolve) => { reachedLatest = resolve; });
    let reads = 0;
    // The store is unchanged: ordering comes from the builder, not from a
    // compare-and-swap in the store.
    const store: AuditCheckpointStore = {
      getByTreeSize: (input, size) => inner.getByTreeSize(input, size),
      putIfAbsent: (checkpoint) => inner.putIfAbsent(checkpoint),
      async getLatest(input) {
        reads += 1;
        const latest = await inner.getLatest(input);
        if (reads === 1) {
          reachedLatest();
          await gate;
        }
        return latest;
      },
    };
    const builder = new AuditCheckpointBuilder({
      journal, store, signer: new TestSigner(), hasher,
    });

    await append(journal, entry(3));
    const four = builder.createCheckpoint(ledger);
    await reached;
    await append(journal, entry(4));
    const five = builder.createCheckpoint(ledger);
    await new Promise((resolve) => setTimeout(resolve, 10));
    release();

    const [sizeFour, sizeFive] = await Promise.all([four, five]);
    expect(sizeFour.core).toMatchObject({
      treeSize: '4', previousCheckpointDigest: base.checkpointDigest,
    });
    expect(sizeFive.core).toMatchObject({
      treeSize: '5', previousCheckpointDigest: sizeFour.checkpointDigest,
    });
  });

  it('replays a failed lifecycle hook on the next call after the ledger has grown', async () => {
    const journal = new MemoryAuditJournal();
    await append(journal, entry(0));
    await append(journal, entry(1));
    const seen: string[] = [];
    let failures = 0;
    const builder = new AuditCheckpointBuilder({
      journal,
      store: new MemoryAuditCheckpointStore(),
      signer: new TestSigner(),
      hasher: new CryptoProviderAuditHasher(new NodeCryptoProvider()),
      onCheckpointCreated: async (checkpoint) => {
        if (failures > 0) {
          failures -= 1;
          throw new Error('transient lifecycle append failure');
        }
        seen.push(checkpoint.core.treeSize);
      },
    });

    failures = 1;
    await expect(builder.createCheckpoint(ledger)).rejects.toThrow(/transient/); // size 2
    await append(journal, entry(2));
    // The size-3 call replays the size-2 hook first; when the replay fails
    // again, both stay due, in order.
    failures = 1;
    await expect(builder.createCheckpoint(ledger)).rejects.toThrow(/transient/);
    expect(seen).toEqual([]);
    await append(journal, entry(3));
    await builder.createCheckpoint(ledger); // size 4
    expect(seen).toEqual(['2', '3', '4']);
    await builder.createCheckpoint(ledger);
    expect(seen).toEqual(['2', '3', '4']);
  });

  it('runs the lifecycle hook again after it failed for an already stored checkpoint', async () => {
    const journal = new MemoryAuditJournal();
    await append(journal, entry(0));
    await append(journal, entry(1));
    const store = new MemoryAuditCheckpointStore();
    const hasher = new CryptoProviderAuditHasher(new NodeCryptoProvider());
    const seen: string[] = [];
    let failures = 1;
    const onCheckpointCreated = async (checkpoint: { checkpointDigest: string }) => {
      if (failures-- > 0) throw new Error('transient lifecycle append failure');
      seen.push(checkpoint.checkpointDigest);
    };
    const builder = new AuditCheckpointBuilder({
      journal, store, signer: new TestSigner(), hasher, onCheckpointCreated,
    });

    await expect(builder.createCheckpoint(ledger)).rejects.toThrow(/transient/);
    const retried = await builder.createCheckpoint(ledger);
    expect(seen).toEqual([retried.checkpointDigest]);
    // A completed hook is not repeated, by this builder or by another one.
    await builder.createCheckpoint(ledger);
    await new AuditCheckpointBuilder({
      journal, store, signer: new TestSigner(), hasher, onCheckpointCreated,
    }).createCheckpoint(ledger);
    expect(seen).toEqual([retried.checkpointDigest]);
  });
});

describe('AuditCheckpointBuilder.proofsFor', () => {
  const hasher = new CryptoProviderAuditHasher(new NodeCryptoProvider());

  /** Checkpoints signed as the journal grows to each size, and a builder that counts its reads. */
  async function checkpointed(sizes: readonly number[]) {
    const journal = new MemoryAuditJournal();
    const store = new MemoryAuditCheckpointStore();
    const signer = new TestSigner();
    const writer = new AuditCheckpointBuilder({ journal, store, signer, hasher });
    const checkpoints: SignedAuditCheckpointV1[] = [];
    let next = 0;
    for (const size of sizes) {
      for (; next < size; next += 1) await append(journal, entry(next));
      checkpoints.push(await writer.createCheckpoint(ledger));
    }
    const reads = { count: 0 };
    const counted: AuditJournalProvider = {
      capabilities: journal.capabilities,
      getHead: (input) => journal.getHead(input),
      getByIdempotencyKey: (ledgerId, key) => journal.getByIdempotencyKey(ledgerId, key),
      compareAndAppend: (input) => journal.compareAndAppend(input),
      readRange: (input) => {
        reads.count += 1;
        return journal.readRange(input);
      },
    };
    const builder = new AuditCheckpointBuilder({ journal: counted, store, signer, hasher });
    return { builder, checkpoints, reads };
  }

  it('proves every entry and extension of several checkpoints from one journal read', async () => {
    const { builder, checkpoints, reads } = await checkpointed([1, 2, 5, 8, 13, 21, 33]);
    const proofs = await builder.proofsFor(ledger, [...checkpoints].reverse());

    for (const [position, checkpoint] of checkpoints.entries()) {
      for (let sequence = 0; sequence < Number(checkpoint.core.treeSize); sequence += 1) {
        const proof = await proofs.inclusionProof(String(sequence), checkpoint);
        expect(proof).toMatchObject({
          leafIndex: String(sequence),
          treeSize: checkpoint.core.treeSize,
        });
        await expect(builder.verifyInclusion(entry(sequence).entryDigest, checkpoint, proof))
          .resolves.toBe(true);
      }
      for (const older of checkpoints.slice(0, position)) {
        await expect(builder.verifyConsistency({
          oldTreeSize: older.core.treeSize,
          oldRoot: older.core.rootDigest,
          checkpoint,
          proof: await proofs.consistencyProof(older.core.treeSize, checkpoint),
        })).resolves.toBe(true);
      }
    }
    expect(reads.count).toBe(1);
  });

  it('refuses what inclusionProof and consistencyProof refuse', async () => {
    const { builder, checkpoints: [small, large], reads } = await checkpointed([3, 5]);
    const otherEpoch = structuredClone(large!);
    otherEpoch.core.ledgerEpochId = 'epoch_other';
    await expect(builder.proofsFor(ledger, [small!, otherEpoch])).rejects.toMatchObject({
      code: 'AUDIT_LEDGER_MISMATCH',
    });
    expect(reads.count).toBe(0);
    const otherHead = structuredClone(small!);
    otherHead.core.headEntryDigest = hash('f');
    await expect(builder.proofsFor(ledger, [large!, otherHead])).rejects.toMatchObject({
      code: 'AUDIT_CHECKPOINT_INVALID',
    });
    const beyondJournal = structuredClone(large!);
    beyondJournal.core.treeSize = '6';
    await expect(builder.proofsFor(ledger, [beyondJournal])).rejects.toMatchObject({
      code: 'AUDIT_CHECKPOINT_INVALID',
    });

    // The proofs hold the five entries `large` covers; `small` still covers only three.
    const proofs = await builder.proofsFor(ledger, [small!, large!]);
    for (const sequence of ['3', '01']) {
      await expect(proofs.inclusionProof(sequence, small!)).rejects.toMatchObject({
        code: 'AUDIT_CHECKPOINT_INVALID',
      });
    }
    await expect(proofs.inclusionProof('0', otherHead)).rejects.toMatchObject({
      code: 'AUDIT_CHECKPOINT_INVALID',
    });
    await expect(proofs.inclusionProof('0', otherEpoch)).rejects.toMatchObject({
      code: 'AUDIT_LEDGER_MISMATCH',
    });
    await expect(proofs.consistencyProof('01', large!)).rejects.toMatchObject({
      code: 'AUDIT_CHECKPOINT_INVALID',
    });
    for (const oldTreeSize of ['0', '4']) {
      await expect(proofs.consistencyProof(oldTreeSize, small!)).rejects.toThrow(RangeError);
    }
    await expect((await builder.proofsFor(ledger, [small!])).inclusionProof('0', large!))
      .rejects.toThrow(/larger than the journal/);
    await expect((await builder.proofsFor(ledger, [])).inclusionProof('0', small!))
      .rejects.toThrow(RangeError);
    expect(reads.count).toBe(4);
  });
});
