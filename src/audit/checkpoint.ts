import { canonicalizeJsonBytes } from '../utils/canonical-json.js';
import { KeyedLock } from '../utils/keyed-lock.js';
import type { AuditHasher, AuditSignatureVerifier, AuditSigner } from './crypto.js';
import { hashAuditValue } from './crypto.js';
import { AUDIT_DIGEST_DOMAINS } from './integrity.js';
import {
  AUDIT_CHECKPOINT_CONFLICT_REASONS,
  AUDIT_ERROR_CODES,
  AuditProtocolError,
} from './errors.js';
import { Rfc9162MerkleProver, Rfc9162MerkleTree } from './merkle.js';
import { parseAuditCheckpointCore } from './schemas.js';
import type { AuditJournalProvider } from './providers/journal.js';
import {
  requireStoredAuditLeaves,
  StoredAuditEntryVerifier,
  type StoredAuditEntryVerification,
} from './stored-entry.js';
import type {
  AuditLedgerRef,
  AuditMerkleConsistencyProofV1,
  AuditMerkleInclusionProofV1,
  DecimalString,
  Digest,
  SignedAuditCheckpointV1,
  SignedAuditEntryV1,
} from './types.js';

const CHECKPOINT_SCHEMA =
  'https://schema.kya-os.org/v1/protocol/audit/checkpoint/v1.0.0' as const;
const CHECKPOINT_SUITE = 'KYA-AUDIT-RFC9162-SHA256-JWS-2026' as const;

function ledgerKey(ledger: AuditLedgerRef): string {
  return `${ledger.ledgerId}\0${ledger.ledgerEpochId}`;
}

function checkpointKey(ledger: AuditLedgerRef, treeSize: DecimalString): string {
  return `${ledgerKey(ledger)}\0${treeSize}`;
}

function parseDecimal(value: DecimalString, label: string): bigint {
  if (!/^(0|[1-9][0-9]*)$/.test(value)) {
    throw new AuditProtocolError(
      AUDIT_ERROR_CODES.CHECKPOINT_INVALID,
      `${label} must be a canonical non-negative decimal string`,
    );
  }
  return BigInt(value);
}

function toSafeNumber(value: bigint, label: string): number {
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new AuditProtocolError(
      AUDIT_ERROR_CODES.CHECKPOINT_INVALID,
      `${label} exceeds this implementation's safe in-memory proof range`,
    );
  }
  return Number(value);
}

function checkpointTreeSize(checkpoint: SignedAuditCheckpointV1): number {
  return toSafeNumber(
    parseDecimal(checkpoint.core.treeSize, 'Checkpoint tree size'),
    'Checkpoint tree size',
  );
}

function assertCheckpointLedger(
  ledger: AuditLedgerRef,
  checkpoint: SignedAuditCheckpointV1,
): void {
  if (checkpoint.core.ledgerId !== ledger.ledgerId ||
    checkpoint.core.ledgerEpochId !== ledger.ledgerEpochId) {
    throw new AuditProtocolError(
      AUDIT_ERROR_CODES.LEDGER_MISMATCH,
      'Checkpoint belongs to a different ledger or epoch',
    );
  }
}

/** The first `size` of the journal's entry digests end at the head entry `checkpoint` signed. */
function assertJournalHead(
  digests: readonly Digest[],
  size: number,
  checkpoint: SignedAuditCheckpointV1,
): void {
  if (size > digests.length || digests[size - 1] !== checkpoint.core.headEntryDigest) {
    throw new AuditProtocolError(
      AUDIT_ERROR_CODES.CHECKPOINT_INVALID,
      'Journal range does not match the signed checkpoint head',
    );
  }
}

function deepFreeze<T>(value: T): T {
  if (typeof value !== 'object' || value === null || Object.isFrozen(value)) return value;
  for (const child of Object.values(value)) deepFreeze(child);
  return Object.freeze(value);
}

/** Whether two checkpoints commit the same tree of one ledger epoch, whoever signed them and when. */
function sameTree(left: SignedAuditCheckpointV1, right: SignedAuditCheckpointV1): boolean {
  return left.core.ledgerId === right.core.ledgerId &&
    left.core.ledgerEpochId === right.core.ledgerEpochId &&
    left.core.treeSize === right.core.treeSize &&
    left.core.rootDigest === right.core.rootDigest &&
    left.core.headEntryDigest === right.core.headEntryDigest;
}

/**
 * The refusal of `signed` when the store already holds `stored` at its tree
 * size. Only a stored checkpoint over the same tree is a lost race: one over
 * another tree is a second signed view of the ledger at that size.
 */
function storedConflict(
  signed: SignedAuditCheckpointV1,
  stored: SignedAuditCheckpointV1,
): AuditProtocolError {
  const treeSize = signed.core.treeSize;
  return sameTree(signed, stored)
    ? new AuditProtocolError(
      AUDIT_ERROR_CODES.CHECKPOINT_CONFLICT,
      'A different checkpoint already exists at this tree size',
      { treeSize, reason: AUDIT_CHECKPOINT_CONFLICT_REASONS.LOST_RACE },
    )
    : new AuditProtocolError(
      AUDIT_ERROR_CODES.CHECKPOINT_CONFLICT,
      'A checkpoint over a different tree already exists at this tree size',
      { treeSize, reason: AUDIT_CHECKPOINT_CONFLICT_REASONS.FORK },
    );
}

export type AuditCheckpointPutResult =
  | { kind: 'inserted'; checkpoint: SignedAuditCheckpointV1 }
  | { kind: 'existing'; checkpoint: SignedAuditCheckpointV1 }
  | { kind: 'conflict'; checkpoint: SignedAuditCheckpointV1 };

export interface AuditCheckpointStore {
  getLatest(ledger: AuditLedgerRef): Promise<SignedAuditCheckpointV1 | null>;
  getByTreeSize(
    ledger: AuditLedgerRef,
    treeSize: DecimalString,
  ): Promise<SignedAuditCheckpointV1 | null>;
  putIfAbsent(checkpoint: SignedAuditCheckpointV1): Promise<AuditCheckpointPutResult>;
}

/** Ephemeral reference store; durable adapters must preserve the same CAS semantics. */
export class MemoryAuditCheckpointStore implements AuditCheckpointStore {
  private readonly checkpoints = new Map<string, SignedAuditCheckpointV1>();
  private readonly latest = new Map<string, SignedAuditCheckpointV1>();

  async getLatest(ledger: AuditLedgerRef): Promise<SignedAuditCheckpointV1 | null> {
    return this.latest.get(ledgerKey(ledger)) ?? null;
  }

  async getByTreeSize(
    ledger: AuditLedgerRef,
    treeSize: DecimalString,
  ): Promise<SignedAuditCheckpointV1 | null> {
    return this.checkpoints.get(checkpointKey(ledger, treeSize)) ?? null;
  }

  async putIfAbsent(checkpoint: SignedAuditCheckpointV1): Promise<AuditCheckpointPutResult> {
    const ledger = checkpoint.core;
    const key = checkpointKey(ledger, checkpoint.core.treeSize);
    const existing = this.checkpoints.get(key);
    if (existing !== undefined) {
      return existing.checkpointDigest === checkpoint.checkpointDigest
        ? { kind: 'existing', checkpoint: existing }
        : { kind: 'conflict', checkpoint: existing };
    }

    const frozen = deepFreeze(checkpoint);
    this.checkpoints.set(key, frozen);
    const current = this.latest.get(ledgerKey(ledger));
    if (current === undefined ||
      BigInt(current.core.treeSize) < BigInt(checkpoint.core.treeSize)) {
      this.latest.set(ledgerKey(ledger), frozen);
    }
    return { kind: 'inserted', checkpoint: frozen };
  }
}

/**
 * Inclusion and consistency proofs against checkpoints of one ledger epoch,
 * over one read of its journal. Each method returns, and refuses, what the
 * `AuditCheckpointBuilder` method of the same name does for that checkpoint.
 * @since 1.27.0
 */
export interface AuditCheckpointProofs {
  inclusionProof(
    sequence: DecimalString,
    checkpoint: SignedAuditCheckpointV1,
  ): Promise<AuditMerkleInclusionProofV1>;
  consistencyProof(
    oldTreeSize: DecimalString,
    checkpoint: SignedAuditCheckpointV1,
  ): Promise<AuditMerkleConsistencyProofV1>;
}

class JournalCheckpointProofs implements AuditCheckpointProofs {
  private readonly prover: Rfc9162MerkleProver;
  private readonly indexes: Map<DecimalString, number>;

  constructor(
    private readonly ledger: AuditLedgerRef,
    private readonly digests: readonly Digest[],
    sequences: readonly DecimalString[],
    hasher: AuditHasher,
  ) {
    this.prover = new Rfc9162MerkleProver(hasher, digests);
    this.indexes = new Map(sequences.map((sequence, index) => [sequence, index]));
  }

  async inclusionProof(
    sequence: DecimalString,
    checkpoint: SignedAuditCheckpointV1,
  ): Promise<AuditMerkleInclusionProofV1> {
    const size = this.treeSize(checkpoint);
    const index = this.indexes.get(sequence);
    if (index === undefined || index >= size) {
      throw new AuditProtocolError(
        AUDIT_ERROR_CODES.CHECKPOINT_INVALID,
        'Sequence is not included in the checkpoint',
        { sequence, treeSize: checkpoint.core.treeSize },
      );
    }
    return deepFreeze({
      leafIndex: String(index),
      treeSize: checkpoint.core.treeSize,
      auditPath: await this.prover.inclusionProof(index, size),
    });
  }

  async consistencyProof(
    oldTreeSize: DecimalString,
    checkpoint: SignedAuditCheckpointV1,
  ): Promise<AuditMerkleConsistencyProofV1> {
    const size = this.treeSize(checkpoint);
    const oldSize = toSafeNumber(parseDecimal(oldTreeSize, 'Old tree size'), 'Old tree size');
    return deepFreeze({
      oldTreeSize,
      newTreeSize: checkpoint.core.treeSize,
      auditPath: await this.prover.consistencyProof(oldSize, size),
    });
  }

  /** The checkpoint's tree size, once it is shown to be a tree over the entries read. */
  private treeSize(checkpoint: SignedAuditCheckpointV1): number {
    assertCheckpointLedger(this.ledger, checkpoint);
    const size = checkpointTreeSize(checkpoint);
    if (size > this.digests.length) {
      throw new RangeError('Checkpoint is larger than the journal range these proofs read');
    }
    assertJournalHead(this.digests, size, checkpoint);
    return size;
  }
}

export interface AuditCheckpointBuilderOptions {
  journal: AuditJournalProvider;
  store: AuditCheckpointStore;
  signer: AuditSigner;
  hasher: AuditHasher;
  clock?: { now(): number };
  /**
   * Lifecycle hook for a newly stored checkpoint. If it throws, this builder's
   * next `createCheckpoint` call runs it again for that checkpoint, before any
   * newer one, so it must be idempotent on the checkpoint digest.
   */
  onCheckpointCreated?: (checkpoint: SignedAuditCheckpointV1) => Promise<void> | void;
  /**
   * Verifies the recorder receipts in the journal: the builder signs only over
   * leaves that chain, name the recorder key the epoch's genesis names, and
   * verify as that recorder's for this ledger epoch, and refuses with
   * `AUDIT_JOURNAL_FAILURE` otherwise. Without it the builder verifies with
   * `signer.verifier()` when the genesis names the signer's own key, or with
   * one derived from the Ed25519 did:key `signer.ref` names, as the recorder
   * does, when the signer derives none; when the genesis names another key, it
   * trusts the leaves as written with a warning naming that key, and it trusts
   * the journal as written, with a warning, when no verifier can be derived.
   * @since 1.26.0
   */
  signatures?: AuditSignatureVerifier;
}

/** Creates append-only RFC 9162 checkpoints from a stable journal high-water mark. */
export class AuditCheckpointBuilder {
  private readonly tree: Rfc9162MerkleTree;
  private readonly clock: { now(): number };
  private readonly ledgerTurns = new KeyedLock();
  /** Per ledger, stored checkpoints whose lifecycle hook has not completed, oldest first. */
  private readonly failedHooks = new Map<string, SignedAuditCheckpointV1[]>();
  /** Per ledger, the latest checkpoint whose every leaf this builder verified. */
  private readonly verifiedCheckpoints = new Map<string, Digest>();
  /** How the leaves a checkpoint will cover are checked before it is signed. */
  private readonly storedEntries: StoredAuditEntryVerifier;

  constructor(private readonly options: AuditCheckpointBuilderOptions) {
    this.tree = new Rfc9162MerkleTree(options.hasher);
    this.clock = options.clock ?? Date;
    this.storedEntries = new StoredAuditEntryVerifier(options);
  }

  async createCheckpoint(ledger: AuditLedgerRef): Promise<SignedAuditCheckpointV1> {
    // Serialized per ledger so concurrent calls chain to each other in tree-size
    // order instead of both chaining to the same predecessor. The lifecycle hook
    // runs outside the lock because it typically appends to the same journal.
    const { checkpoint, inserted } = await this.serialized(
      ledger,
      () => this.storeCheckpoint(ledger),
    );
    const hook = this.options.onCheckpointCreated;
    if (hook === undefined) return checkpoint;
    // A stored checkpoint is never inserted again, so a hook that failed would
    // otherwise be lost. Failed hooks run again first, in order, on the next
    // call, whether or not the ledger has grown since.
    const key = ledgerKey(ledger);
    const due = this.failedHooks.get(key) ?? [];
    this.failedHooks.delete(key);
    if (inserted) due.push(checkpoint);
    for (let index = 0; index < due.length; index += 1) {
      try {
        await hook(due[index]!);
      } catch (error) {
        this.failedHooks.set(key, [...due.slice(index), ...(this.failedHooks.get(key) ?? [])]);
        throw error;
      }
    }
    return checkpoint;
  }

  private serialized<T>(ledger: AuditLedgerRef, operation: () => Promise<T>): Promise<T> {
    return this.ledgerTurns.run(ledgerKey(ledger), operation);
  }

  private async storeCheckpoint(
    ledger: AuditLedgerRef,
  ): Promise<{ checkpoint: SignedAuditCheckpointV1; inserted: boolean }> {
    const entries = await this.snapshotAtHead(ledger);
    if (entries.length === 0) {
      throw new AuditProtocolError(
        AUDIT_ERROR_CODES.CHECKPOINT_INVALID,
        'Cannot checkpoint an empty audit epoch',
      );
    }

    const treeSize = String(entries.length);
    const leaves = new Rfc9162MerkleProver(
      this.options.hasher,
      entries.map((entry) => entry.entryDigest),
    );
    const previous = await this.options.store.getLatest(ledger);
    if (previous !== null) {
      await this.assertExtends(previous, entries, leaves);
      if (previous.core.treeSize === treeSize) return { checkpoint: previous, inserted: false };
    }

    const verification = await this.storedEntries.verification();
    if (verification !== undefined) await this.assertLeavesReceipted(ledger, entries, previous, verification);
    const signed = await this.signCheckpoint(ledger, entries, previous, leaves);
    const result = await this.options.store.putIfAbsent(signed);
    if (result.kind === 'conflict') throw storedConflict(signed, result.checkpoint);
    if (verification !== undefined) {
      this.verifiedCheckpoints.set(ledgerKey(ledger), result.checkpoint.checkpointDigest);
    }
    return { checkpoint: result.checkpoint, inserted: result.kind === 'inserted' };
  }

  /**
   * Every leaf the checkpoint will cover is a stored entry its recorder
   * signed for this ledger epoch, as `verification` checks, chained to the leaf
   * before it.
   * `assertExtends` has shown the journal still holds `previous`'s tree, so
   * when this builder verified every leaf of that tree, only later ones are new.
   */
  private async assertLeavesReceipted(
    ledger: AuditLedgerRef,
    entries: readonly SignedAuditEntryV1[],
    previous: SignedAuditCheckpointV1 | null,
    verification: StoredAuditEntryVerification,
  ): Promise<void> {
    const from = previous !== null &&
      this.verifiedCheckpoints.get(ledgerKey(ledger)) === previous.checkpointDigest
      ? Number(previous.core.treeSize)
      : 0;
    await requireStoredAuditLeaves(entries, from, ledger, verification);
  }

  /**
   * A journal that has grown since the latest checkpoint must still hold that
   * checkpoint's exact tree as its prefix. Otherwise the history was rewritten
   * or restored, and chaining a new checkpoint to it would sign a split view.
   */
  private async assertExtends(
    previous: SignedAuditCheckpointV1,
    entries: readonly SignedAuditEntryV1[],
    leaves: Rfc9162MerkleProver,
  ): Promise<void> {
    const previousSize = parseDecimal(previous.core.treeSize, 'Previous tree size');
    if (previousSize > BigInt(entries.length)) {
      throw new AuditProtocolError(
        AUDIT_ERROR_CODES.CHECKPOINT_ROLLBACK,
        'Journal tree size is behind the latest signed checkpoint',
      );
    }
    const prefixSize = Number(previousSize);
    if (previous.core.rootDigest !== await leaves.root(prefixSize) ||
      previous.core.headEntryDigest !== entries[prefixSize - 1]?.entryDigest) {
      throw new AuditProtocolError(
        AUDIT_ERROR_CODES.CHECKPOINT_CONFLICT,
        'Journal content forked at or below the latest checkpointed tree size',
        { treeSize: previous.core.treeSize, reason: AUDIT_CHECKPOINT_CONFLICT_REASONS.FORK },
      );
    }
  }

  private async signCheckpoint(
    ledger: AuditLedgerRef,
    entries: readonly SignedAuditEntryV1[],
    previous: SignedAuditCheckpointV1 | null,
    leaves: Rfc9162MerkleProver,
  ): Promise<SignedAuditCheckpointV1> {
    const treeSize = String(entries.length);
    const first = entries[0]!;
    const last = entries[entries.length - 1]!;
    const core = parseAuditCheckpointCore({
      schema: CHECKPOINT_SCHEMA,
      checkpointId: `checkpoint:${ledger.ledgerId}:${ledger.ledgerEpochId}:${treeSize}`,
      ...ledger,
      treeSize,
      firstSequence: first.core.sequence,
      lastSequence: last.core.sequence,
      rootDigest: await leaves.root(),
      headEntryDigest: last.entryDigest,
      previousCheckpointDigest: previous?.checkpointDigest ?? null,
      createdAt: this.clock.now(),
      issuer: this.options.signer.ref,
      integritySuite: CHECKPOINT_SUITE,
    });
    const checkpointDigest = await hashAuditValue(
      this.options.hasher,
      AUDIT_DIGEST_DOMAINS.checkpoint,
      core,
    );
    return deepFreeze({
      core,
      checkpointDigest,
      jws: await this.options.signer.sign(canonicalizeJsonBytes(core)),
    });
  }

  /**
   * Proofs against any of `checkpoints`, all of `ledger`, from one journal read
   * through the largest of them, refused as `inclusionProof` refuses each.
   * Every subtree is hashed once for all of them: proving each entry of an
   * n-entry checkpoint costs 2n - 2 hashes, where `inclusionProof` per entry
   * reads the journal n times and hashes the tree each time.
   * @since 1.27.0
   */
  async proofsFor(
    ledger: AuditLedgerRef,
    checkpoints: readonly SignedAuditCheckpointV1[],
  ): Promise<AuditCheckpointProofs> {
    const sizes = checkpoints.map((checkpoint) => {
      assertCheckpointLedger(ledger, checkpoint);
      return checkpointTreeSize(checkpoint);
    });
    const size = sizes.reduce((largest, next) => Math.max(largest, next), 0);
    const entries = size === 0 ? [] : await this.readEntries(ledger, size);
    const digests = entries.map((entry) => entry.entryDigest);
    checkpoints.forEach((checkpoint, index) => assertJournalHead(digests, sizes[index]!, checkpoint));
    const sequences = entries.map((entry) => entry.core.sequence);
    return new JournalCheckpointProofs(ledger, digests, sequences, this.options.hasher);
  }

  async inclusionProof(
    ledger: AuditLedgerRef,
    sequence: DecimalString,
    checkpoint: SignedAuditCheckpointV1,
  ): Promise<AuditMerkleInclusionProofV1> {
    return (await this.proofsFor(ledger, [checkpoint])).inclusionProof(sequence, checkpoint);
  }

  async consistencyProof(
    ledger: AuditLedgerRef,
    oldTreeSize: DecimalString,
    checkpoint: SignedAuditCheckpointV1,
  ): Promise<AuditMerkleConsistencyProofV1> {
    return (await this.proofsFor(ledger, [checkpoint])).consistencyProof(oldTreeSize, checkpoint);
  }

  async rootForRange(ledger: AuditLedgerRef, treeSize: DecimalString): Promise<Digest> {
    const size = toSafeNumber(parseDecimal(treeSize, 'Tree size'), 'Tree size');
    if (size === 0) return this.tree.root([]);
    const entries = await this.readEntries(ledger, size);
    if (entries.length !== size) {
      throw new AuditProtocolError(
        AUDIT_ERROR_CODES.CHECKPOINT_INVALID,
        'Journal does not contain the requested tree range',
        { treeSize },
      );
    }
    return this.tree.root(entries.map((entry) => entry.entryDigest));
  }

  async verifyInclusion(
    entryDigest: Digest,
    checkpoint: SignedAuditCheckpointV1,
    proof: AuditMerkleInclusionProofV1,
  ): Promise<boolean> {
    if (proof.treeSize !== checkpoint.core.treeSize) return false;
    return this.tree.verifyInclusion({
      leaf: entryDigest,
      leafIndex: toSafeNumber(parseDecimal(proof.leafIndex, 'Leaf index'), 'Leaf index'),
      treeSize: toSafeNumber(parseDecimal(proof.treeSize, 'Tree size'), 'Tree size'),
      root: checkpoint.core.rootDigest,
      auditPath: proof.auditPath,
    });
  }

  async verifyConsistency(input: {
    oldTreeSize: DecimalString;
    oldRoot: Digest;
    checkpoint: SignedAuditCheckpointV1;
    proof: AuditMerkleConsistencyProofV1;
  }): Promise<boolean> {
    if (input.proof.oldTreeSize !== input.oldTreeSize ||
      input.proof.newTreeSize !== input.checkpoint.core.treeSize) return false;
    return this.tree.verifyConsistency({
      oldSize: toSafeNumber(parseDecimal(input.oldTreeSize, 'Old tree size'), 'Old tree size'),
      newSize: toSafeNumber(
        parseDecimal(input.checkpoint.core.treeSize, 'New tree size'),
        'New tree size',
      ),
      oldRoot: input.oldRoot,
      newRoot: input.checkpoint.core.rootDigest,
      auditPath: input.proof.auditPath,
    });
  }

  private async snapshotAtHead(ledger: AuditLedgerRef): Promise<SignedAuditEntryV1[]> {
    const head = await this.options.journal.getHead(ledger);
    if (head === null) return [];
    const expectedCount = toSafeNumber(
      parseDecimal(head.sequence, 'Journal head sequence') + 1n,
      'Journal tree size',
    );
    const entries = await this.readEntries(ledger, expectedCount);
    const last = entries[entries.length - 1];
    if (entries.length !== expectedCount || last?.entryDigest !== head.entryDigest) {
      throw new AuditProtocolError(
        AUDIT_ERROR_CODES.JOURNAL_FAILURE,
        'Journal could not provide a stable range through its reported head',
      );
    }
    return entries;
  }

  private async readEntries(
    ledger: AuditLedgerRef,
    limit: number,
  ): Promise<SignedAuditEntryV1[]> {
    const result: SignedAuditEntryV1[] = [];
    for await (const entry of this.options.journal.readRange({ ...ledger, limit })) {
      if (BigInt(entry.core.sequence) !== BigInt(result.length)) {
        throw new AuditProtocolError(
          AUDIT_ERROR_CODES.JOURNAL_FAILURE,
          'Audit journal range is not contiguous from sequence zero',
        );
      }
      result.push(entry);
    }
    return result;
  }
}
