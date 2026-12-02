import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { CryptoProviderAuditHasher, type AuditHasher } from '../crypto.js';
import { Rfc9162MerkleProver, Rfc9162MerkleTree } from '../merkle.js';
import type { Digest } from '../types.js';

const digest = (index: number) =>
  `sha256:${createHash('sha256').update(`entry-${index}`).digest('hex')}` as Digest;

const nodeHash = (prefix: number, ...parts: Uint8Array[]) => {
  const hash = createHash('sha256');
  hash.update(Uint8Array.of(prefix));
  for (const part of parts) hash.update(part);
  return `sha256:${hash.digest('hex')}`;
};

const bytes = (value: Digest) => Buffer.from(value.slice('sha256:'.length), 'hex');

describe('RFC 9162 Merkle tree', () => {
  const tree = new Rfc9162MerkleTree(
    new CryptoProviderAuditHasher(new NodeCryptoProvider()),
  );

  it('uses the RFC leaf and node domain-separation bytes', async () => {
    const left = digest(0);
    const right = digest(1);
    const leftLeaf = nodeHash(0x00, bytes(left));
    const rightLeaf = nodeHash(0x00, bytes(right));
    const expectedRoot = nodeHash(0x01, bytes(leftLeaf as Digest), bytes(rightLeaf as Digest));

    expect(await tree.leafHash(left)).toBe(leftLeaf);
    expect(await tree.root([left, right])).toBe(expectedRoot);
  });

  it('produces valid inclusion proofs for every leaf in an uneven tree', async () => {
    const leaves = Array.from({ length: 7 }, (_, index) => digest(index));
    const root = await tree.root(leaves);

    for (let index = 0; index < leaves.length; index += 1) {
      const proof = await tree.inclusionProof(leaves, index);
      await expect(tree.verifyInclusion({
        leaf: leaves[index]!,
        leafIndex: index,
        treeSize: leaves.length,
        root,
        auditPath: proof,
      })).resolves.toBe(true);
    }
  });

  it('rejects a mutated inclusion path', async () => {
    const leaves = Array.from({ length: 7 }, (_, index) => digest(index));
    const proof = await tree.inclusionProof(leaves, 3);
    proof[0] = digest(99);

    expect(await tree.verifyInclusion({
      leaf: leaves[3]!,
      leafIndex: 3,
      treeSize: leaves.length,
      root: await tree.root(leaves),
      auditPath: proof,
    })).toBe(false);
  });

  it('proves consistency for every prefix of growing uneven trees', async () => {
    const leaves = Array.from({ length: 20 }, (_, index) => digest(index));
    const newRoot = await tree.root(leaves);

    for (let oldSize = 1; oldSize <= leaves.length; oldSize += 1) {
      const oldRoot = await tree.root(leaves.slice(0, oldSize));
      const proof = await tree.consistencyProof(leaves, oldSize);
      await expect(tree.verifyConsistency({
        oldSize,
        newSize: leaves.length,
        oldRoot,
        newRoot,
        auditPath: proof,
      })).resolves.toBe(true);
    }
  });

  it('rejects inconsistent roots and impossible proof ranges', async () => {
    const leaves = Array.from({ length: 8 }, (_, index) => digest(index));
    const proof = await tree.consistencyProof(leaves, 4);
    expect(await tree.verifyConsistency({
      oldSize: 4,
      newSize: 8,
      oldRoot: digest(100),
      newRoot: await tree.root(leaves),
      auditPath: proof,
    })).toBe(false);
    await expect(tree.consistencyProof(leaves, 9)).rejects.toThrow(/old tree size/i);
  });
});

/** RFC 9162 section 2.1 as written: MTH, PATH and SUBPROOF over node's own SHA-256. */
const largestPowerOfTwoBelow = (size: number) => 2 ** Math.ceil(Math.log2(size) - 1);
const mth = (leaves: readonly Digest[]): Digest => {
  if (leaves.length === 0) return `sha256:${createHash('sha256').digest('hex')}` as Digest;
  if (leaves.length === 1) return nodeHash(0x00, bytes(leaves[0]!)) as Digest;
  const k = largestPowerOfTwoBelow(leaves.length);
  return nodeHash(0x01, bytes(mth(leaves.slice(0, k))), bytes(mth(leaves.slice(k)))) as Digest;
};
const path = (m: number, leaves: readonly Digest[]): Digest[] => {
  if (leaves.length === 1) return [];
  const k = largestPowerOfTwoBelow(leaves.length);
  return m < k
    ? [...path(m, leaves.slice(0, k)), mth(leaves.slice(k))]
    : [...path(m - k, leaves.slice(k)), mth(leaves.slice(0, k))];
};
const subproof = (m: number, leaves: readonly Digest[], whole: boolean): Digest[] => {
  if (m === leaves.length) return whole ? [] : [mth(leaves)];
  const k = largestPowerOfTwoBelow(leaves.length);
  return m <= k
    ? [...subproof(m, leaves.slice(0, k), whole), mth(leaves.slice(k))]
    : [...subproof(m - k, leaves.slice(k), false), mth(leaves.slice(0, k))];
};

describe('RFC 9162 Merkle prover', () => {
  const hasher = new CryptoProviderAuditHasher(new NodeCryptoProvider());
  const leaves = Array.from({ length: 100 }, (_, index) => digest(index));

  it('gives the RFC root and proofs for every tree over a prefix of its leaves', async () => {
    const prover = new Rfc9162MerkleProver(hasher, leaves.slice(0, 33));
    for (let size = 0; size <= 33; size += 1) {
      const tree = leaves.slice(0, size);
      expect(await prover.root(size)).toBe(mth(tree));
      for (let index = 0; index < size; index += 1) {
        expect(await prover.inclusionProof(index, size)).toEqual(path(index, tree));
      }
      for (let oldSize = 1; oldSize <= size; oldSize += 1) {
        expect(await prover.consistencyProof(oldSize, size)).toEqual(subproof(oldSize, tree, true));
      }
    }
  });

  it('hashes each subtree once, however many roots and proofs share it', async () => {
    let hashes = 0;
    const counting: AuditHasher = {
      sha256: (data) => {
        hashes += 1;
        return hasher.sha256(data);
      },
    };
    const prover = new Rfc9162MerkleProver(counting, leaves);

    await Promise.all(leaves.map((_, index) => prover.inclusionProof(index)));
    // Every node of the 100-leaf tree but its root.
    expect(hashes).toBe(198);
    await prover.root();
    expect(hashes).toBe(199);
    await prover.root(64);
    expect(hashes).toBe(199);
    // [32, 37) and [0, 37) are new; the proof's subtrees are all in the 100-leaf tree.
    await prover.root(37);
    await prover.consistencyProof(37);
    expect(hashes).toBe(201);
  });

  it('keeps its own copy of the leaves', async () => {
    const source = leaves.slice(0, 5);
    const prover = new Rfc9162MerkleProver(hasher, source);
    source[0] = digest(99);
    expect(await prover.root()).toBe(mth(leaves.slice(0, 5)));
  });

  it('refuses a tree it has no leaves for and a leaf or old size outside the tree', async () => {
    const prover = new Rfc9162MerkleProver(hasher, leaves.slice(0, 3));
    await expect(prover.root(4)).rejects.toThrow(RangeError);
    await expect(prover.root(1.5)).rejects.toThrow(/tree size/i);
    await expect(prover.inclusionProof(3)).rejects.toThrow(/identify a leaf/);
    await expect(prover.inclusionProof(0, 0)).rejects.toThrow(/identify a leaf/);
    await expect(prover.inclusionProof(-1)).rejects.toThrow(/non-negative/);
    await expect(prover.consistencyProof(0)).rejects.toThrow(/old tree size/i);
    await expect(prover.consistencyProof(3, 2)).rejects.toThrow(/old tree size/i);
    await expect(new Rfc9162MerkleTree(hasher).inclusionProof([], 0))
      .rejects.toThrow(/identify a leaf/);
  });
});
