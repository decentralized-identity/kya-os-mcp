import type { AuditHasher } from './crypto.js';
import type { Digest } from './types.js';

const DIGEST_PATTERN = /^sha256:([a-f0-9]{64})$/;

export interface AuditInclusionVerification {
  leaf: Digest;
  leafIndex: number;
  treeSize: number;
  root: Digest;
  auditPath: readonly Digest[];
}

export interface AuditConsistencyVerification {
  oldSize: number;
  newSize: number;
  oldRoot: Digest;
  newRoot: Digest;
  auditPath: readonly Digest[];
}

function digestBytes(digest: Digest): Uint8Array {
  const match = DIGEST_PATTERN.exec(digest);
  if (match === null) throw new TypeError('Expected sha256:<lowercase-hex> digest');
  const hex = match[1]!;
  const bytes = new Uint8Array(32);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function concat(...values: readonly Uint8Array[]): Uint8Array {
  const result = new Uint8Array(values.reduce((size, value) => size + value.length, 0));
  let offset = 0;
  for (const value of values) {
    result.set(value, offset);
    offset += value.length;
  }
  return result;
}

function largestPowerOfTwoLessThan(value: number): number {
  let power = 1;
  while (power * 2 < value) power *= 2;
  return power;
}

function validateSize(size: number, label: string): void {
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new RangeError(`${label} must be a non-negative safe integer`);
  }
}

async function leafHash(hasher: AuditHasher, entryDigest: Digest): Promise<Digest> {
  return hasher.sha256(concat(Uint8Array.of(0x00), digestBytes(entryDigest)));
}

async function nodeHash(hasher: AuditHasher, left: Digest, right: Digest): Promise<Digest> {
  return hasher.sha256(concat(Uint8Array.of(0x01), digestBytes(left), digestBytes(right)));
}

/**
 * RFC 9162 roots and proofs for every tree that is a prefix of one list of
 * leaves. A subtree's hash depends only on its own leaves, so each is hashed
 * once and shared by every root and proof that needs it: proving each leaf of
 * an n-leaf tree costs 2n - 2 hashes in all, where a proof made on its own
 * hashes the rest of the tree again.
 * @since 1.27.0
 */
export class Rfc9162MerkleProver {
  private readonly leaves: readonly Digest[];
  private readonly subtrees = new Map<string, Promise<Digest>>();

  constructor(private readonly hasher: AuditHasher, leaves: readonly Digest[]) {
    this.leaves = [...leaves];
  }

  /** The root of the tree over the first `size` leaves, by default all of them. */
  async root(size = this.leaves.length): Promise<Digest> {
    this.validateTreeSize(size);
    return size === 0 ? this.hasher.sha256(new Uint8Array()) : this.subtree(0, size);
  }

  /** RFC 9162 section 2.1.3.1 PATH for `leafIndex` in the tree over the first `size` leaves. */
  async inclusionProof(leafIndex: number, size = this.leaves.length): Promise<Digest[]> {
    this.validateTreeSize(size);
    validateSize(leafIndex, 'Leaf index');
    if (leafIndex >= size) throw new RangeError('Leaf index must identify a leaf in the tree');
    const path: Promise<Digest>[] = [];
    let from = 0;
    let to = size;
    while (to - from > 1) {
      const split = from + largestPowerOfTwoLessThan(to - from);
      if (leafIndex < split) {
        path.push(this.subtree(split, to));
        to = split;
      } else {
        path.push(this.subtree(from, split));
        from = split;
      }
    }
    return (await Promise.all(path)).reverse();
  }

  /** RFC 9162 section 2.1.4.1 PROOF from the tree over `oldSize` leaves to the one over `size`. */
  async consistencyProof(oldSize: number, size = this.leaves.length): Promise<Digest[]> {
    this.validateTreeSize(size);
    validateSize(oldSize, 'Old tree size');
    if (oldSize === 0 || oldSize > size) {
      throw new RangeError('Old tree size must be between 1 and the new tree size');
    }
    const path: Promise<Digest>[] = [];
    let from = 0;
    let to = size;
    // SUBPROOF's flag: whether the old tree is the whole subtree [0, to) still being descended.
    let whole = true;
    while (oldSize !== to) {
      const split = from + largestPowerOfTwoLessThan(to - from);
      if (oldSize <= split) {
        path.push(this.subtree(split, to));
        to = split;
      } else {
        path.push(this.subtree(from, split));
        from = split;
        whole = false;
      }
    }
    if (!whole) path.push(this.subtree(from, to));
    return (await Promise.all(path)).reverse();
  }

  private validateTreeSize(size: number): void {
    validateSize(size, 'Tree size');
    if (size > this.leaves.length) {
      throw new RangeError('Tree size must not exceed the number of leaves');
    }
  }

  /** MTH of the leaves in [from, to), each subtree hashed once. */
  private subtree(from: number, to: number): Promise<Digest> {
    const key = `${from}:${to}`;
    let hash = this.subtrees.get(key);
    if (hash === undefined) {
      hash = to - from === 1
        ? leafHash(this.hasher, this.leaves[from]!)
        : this.join(from, from + largestPowerOfTwoLessThan(to - from), to);
      this.subtrees.set(key, hash);
    }
    return hash;
  }

  private async join(from: number, split: number, to: number): Promise<Digest> {
    const [left, right] = await Promise.all([this.subtree(from, split), this.subtree(split, to)]);
    return nodeHash(this.hasher, left, right);
  }
}

/** RFC 9162 section 2 Merkle tree over immutable audit-entry digests. */
export class Rfc9162MerkleTree {
  constructor(private readonly hasher: AuditHasher) {}

  async leafHash(entryDigest: Digest): Promise<Digest> {
    return leafHash(this.hasher, entryDigest);
  }

  async nodeHash(left: Digest, right: Digest): Promise<Digest> {
    return nodeHash(this.hasher, left, right);
  }

  async root(leaves: readonly Digest[]): Promise<Digest> {
    return new Rfc9162MerkleProver(this.hasher, leaves).root();
  }

  /** One proof; `Rfc9162MerkleProver` makes many over the same leaves at the cost of one. */
  async inclusionProof(leaves: readonly Digest[], leafIndex: number): Promise<Digest[]> {
    return new Rfc9162MerkleProver(this.hasher, leaves).inclusionProof(leafIndex);
  }

  async verifyInclusion(input: AuditInclusionVerification): Promise<boolean> {
    try {
      validateSize(input.leafIndex, 'Leaf index');
      validateSize(input.treeSize, 'Tree size');
      if (input.treeSize === 0 || input.leafIndex >= input.treeSize) return false;

      let leafPosition = input.leafIndex;
      let lastNodePosition = input.treeSize - 1;
      let calculated = await this.leafHash(input.leaf);

      for (const sibling of input.auditPath) {
        if (lastNodePosition === 0) return false;
        if ((leafPosition & 1) === 1 || leafPosition === lastNodePosition) {
          calculated = await this.nodeHash(sibling, calculated);
          while ((leafPosition & 1) === 0 && leafPosition !== 0) {
            leafPosition = Math.floor(leafPosition / 2);
            lastNodePosition = Math.floor(lastNodePosition / 2);
          }
        } else {
          calculated = await this.nodeHash(calculated, sibling);
        }
        leafPosition = Math.floor(leafPosition / 2);
        lastNodePosition = Math.floor(lastNodePosition / 2);
      }
      return lastNodePosition === 0 && calculated === input.root;
    } catch {
      return false;
    }
  }

  /** One proof; `Rfc9162MerkleProver` makes many over the same leaves at the cost of one. */
  async consistencyProof(leaves: readonly Digest[], oldSize: number): Promise<Digest[]> {
    return new Rfc9162MerkleProver(this.hasher, leaves).consistencyProof(oldSize);
  }

  async verifyConsistency(input: AuditConsistencyVerification): Promise<boolean> {
    try {
      validateSize(input.oldSize, 'Old tree size');
      validateSize(input.newSize, 'New tree size');
      if (input.oldSize === 0 || input.oldSize > input.newSize) return false;
      if (input.oldSize === input.newSize) {
        return input.auditPath.length === 0 && input.oldRoot === input.newRoot;
      }

      let oldNode = input.oldSize - 1;
      let newNode = input.newSize - 1;
      while ((oldNode & 1) === 1) {
        oldNode = Math.floor(oldNode / 2);
        newNode = Math.floor(newNode / 2);
      }

      let pathIndex = 0;
      let oldCalculated: Digest;
      let newCalculated: Digest;
      if (oldNode === 0) {
        oldCalculated = input.oldRoot;
        newCalculated = input.oldRoot;
      } else {
        const first = input.auditPath[pathIndex++];
        if (first === undefined) return false;
        oldCalculated = first;
        newCalculated = first;
      }

      for (; pathIndex < input.auditPath.length; pathIndex += 1) {
        if (newNode === 0) return false;
        const sibling = input.auditPath[pathIndex]!;
        if ((oldNode & 1) === 1 || oldNode === newNode) {
          oldCalculated = await this.nodeHash(sibling, oldCalculated);
          newCalculated = await this.nodeHash(sibling, newCalculated);
          while ((oldNode & 1) === 0 && oldNode !== 0) {
            oldNode = Math.floor(oldNode / 2);
            newNode = Math.floor(newNode / 2);
          }
        } else {
          newCalculated = await this.nodeHash(newCalculated, sibling);
        }
        oldNode = Math.floor(oldNode / 2);
        newNode = Math.floor(newNode / 2);
      }

      return newNode === 0 &&
        oldCalculated === input.oldRoot &&
        newCalculated === input.newRoot;
    } catch {
      return false;
    }
  }
}
