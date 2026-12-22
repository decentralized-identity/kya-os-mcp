import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { loadCoreVectorIds, loadVectors } from '../loader.js';
import { assignmentFor, PROFILE_MAP, PROFILES, selectCapability, selectProfiles, validateInventory } from '../profiles.mjs';

const vectors = loadVectors();
const original = loadCoreVectorIds();
const names = Object.keys(PROFILES);
const run = (profile: string) => selectProfiles(vectors, { profile });
const publicVectors = vectors.filter(v => v.category !== 'negotiation');

describe('profile map integrity', () => {
  it('binds both suite pins and assigns every public ID once', () => {
    const manifest = JSON.parse(readFileSync(new URL('../SUITE-MANIFEST.json', import.meta.url), 'utf8'));
    expect(PROFILE_MAP).toMatchObject({
      version: '1.0.0', vectorSetHash: manifest.vectorSetHash, coreVectorSetHash: manifest.coreVectorSetHash,
      suiteVersion: manifest.suiteVersion,
    });
    expect(vectors).toHaveLength(667);
    validateInventory(vectors);
    expect(publicVectors).toHaveLength(659);
    for (const v of vectors) {
      if (v.category === 'negotiation') {
        expect(() => assignmentFor(v.id)).toThrow();
        continue;
      }
      const { group, tier } = assignmentFor(v.id);
      expect(tier).toBe(original.has(v.id) ? 'core' : 'adversarial');
      expect(group.category).toBe(v.category);
      if (group.owner !== 'identity') expect(group.roles[group.owner]).toBeTruthy();
      for (const id of Object.keys(group.roles)) expect(names).toContain(id);
    }
  });

  it('keeps identity as an explorer filter, including the five response proofs shared with Entity Card', () => {
    const identity = selectCapability(vectors, 'identity');
    expect(identity).toEqual(publicVectors.filter(v => assignmentFor(v.id).group.owner === 'identity'));
    expect(identity).toHaveLength(221);
    expect(identity.filter(v => original.has(v.id))).toHaveLength(53);
    const card = new Set(run('card').vectors.map(v => v.id));
    const shared = identity.filter(v => card.has(v.id));
    expect(shared).toHaveLength(5);
    expect(shared).toEqual(publicVectors.filter(v => assignmentFor(v.id).group.topics?.includes('response-binding')));
    expect(() => selectCapability(vectors, 'core')).toThrow();
    expect(() => selectCapability(publicVectors, 'identity')).toThrow();
  });

  it('exposes four versioned profiles, with the binding checks distinct from shared proof checks', () => {
    const counts = Object.fromEntries(names.map(name => [name, run(name).vectors.length]));
    expect(counts).toEqual({ mcp: 7, card: 307, audit: 7, workload: 122 });
    expect(PROFILE_MAP.profiles.mcp).toMatchObject({
      count: 7, roles: ['verifier'],
    });
    for (const [name, entry] of Object.entries(PROFILES)) {
      const selected = run(`${name}@${entry.version}`);
      expect(selected.vectors).toHaveLength(entry.count);
      expect(selectCapability(vectors, name)).toEqual(selected.vectors);
      expect(selected.selection).not.toHaveProperty('binding');
    }
    expect(assignmentFor('signed-proof/legacy-request-shape').group.owner).toBe('mcp');
    for (const id of ['delegation-proof-session-altered', 'prf-stripped-downgrade', 'unknown-profile']) {
      expect(assignmentFor(`signed-proof/${id}`).group.owner).toBe('identity');
    }
    expect(assignmentFor('signed-proof/response-proof-card').group.roles).toEqual({ card: 'verifier' });
    expect(assignmentFor('card-proof/valid').group.roles).toEqual({ card: 'verifier' });
    const combined = run(names.join(','));
    expect(combined.vectors).toHaveLength(443);
    expect(run('mcp,card').selection).toEqual(run('card,mcp').selection);
  });

  it('keeps method and proof topics discoverable in their applicable capabilities', () => {
    type Topic = NonNullable<(typeof PROFILE_MAP.groups)[number]['topics']>[number];
    const topic = (key: Topic) => publicVectors.filter(v => assignmentFor(v.id).group.topics?.includes(key));
    const webvh = topic('webvh');
    expect(webvh).toHaveLength(39);
    expect(webvh.filter(v => assignmentFor(v.id).group.owner === 'identity')).toHaveLength(35);
    expect(webvh.filter(v => assignmentFor(v.id).group.owner === 'card')).toHaveLength(4);
    expect(topic('request-proof')).toEqual(vectors.filter(v => v.category === 'card-proof'));
  });

  it('refuses omissions, duplicates, changed verdicts, tier drift and unrecognized selections', () => {
    const first = vectors[0]!;
    const tail = vectors.slice(1);
    for (const wrong of [publicVectors, tail, [tail[0]!, ...tail], [{ ...first, expected: 'wrong' }, ...tail],
      [{ ...first, tier: 'other' }, ...tail], [{ ...first, id: 'new' }, ...tail]]) {
      expect(() => validateInventory(wrong)).toThrow();
    }
    for (const unknown of [
      'core', 'core@1.0.0', 'mcp,core', 'core@1.0.0,card', 'identity', 'identity@1.0.0', 'audit,identity',
      'constructor', 'mcp@', 'mcp@1.0.1', 'mcp@1.0.0@1', 'mcp,mcp@1.0.0', ',audit',
      'proof', 'proof@1', 'webvh', 'webvh@1.1', 'mcp-extension', 'mcp-extension@1.0.0-draft', 'card,mcp-extension',
    ]) {
      expect(() => run(unknown)).toThrow();
    }
    expect(() => selectProfiles(vectors, { profile: 'workload,card', tier: 'core' })).toThrow(/No profile vectors for workload/);
  });
});
