// The mapping is versioned independently of both the SDK and the pinned vectors.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { URL } from 'node:url';

const digest = value => 'sha256:' + createHash('sha256').update(value).digest('hex');
const source = readFileSync(new URL('./profile-map.json', import.meta.url), 'utf8').replaceAll('\r\n', '\n');
export const PROFILE_MAP_HASH = 'sha256:7302064420fd6f523d9156224e37aa2f00d07b117059e38e86741dac0450a545';
if (digest(source) !== PROFILE_MAP_HASH) throw new Error('Profile map digest mismatch');

function freeze(value) {
  if (value && typeof value === 'object') {
    for (const member of Object.values(value)) freeze(member);
    Object.freeze(value);
  }
  return value;
}
export const PROFILE_MAP = freeze(JSON.parse(source));
// Executable profiles are a subset of the capabilities shown in Builders.
// Shared identity checks have no standalone profile or report version.
export const PROFILES = PROFILE_MAP.profiles;
const index = new Map();
for (const group of PROFILE_MAP.groups) {
  if (group.owner !== 'identity' && !Object.hasOwn(group.roles, group.owner)) {
    throw new Error('Missing primary profile');
  }
  for (const [name, role] of Object.entries(group.roles)) {
    if (!Object.hasOwn(PROFILES, name) || !PROFILES[name].roles.includes(role)) {
      throw new Error(`Unknown profile role ${name}/${role}`);
    }
  }
  for (const tier of ['core', 'adversarial']) {
    for (const id of group[tier]) {
      if (index.has(id)) throw new Error(`Duplicate mapping: ${id}`);
      index.set(id, Object.freeze({ group, tier }));
    }
  }
}

for (const [name, profile] of Object.entries(PROFILES)) {
  const decisions = [...index.values()].filter(({ group }) => Object.hasOwn(group.roles, name)).length;
  if (decisions !== profile.count) {
    throw new Error(`Incorrect profile count for ${name}`);
  }
}

export function assignmentFor(id) {
  const entry = index.get(id);
  if (!entry) throw new Error(`Unmapped profile vector: ${id}`);
  return entry;
}

// The harness validates the entire published suite before applying a public
// selection. Builders keeps the full tier index and filters it by capability.
export function validateInventory(vectors) {
  const rows = vectors.map(({ id, category, expected, tier }) => {
    const entry = index.get(id);
    // The pinned historical Core tier includes eight admission decisions
    // outside every capability filter. The full digest binds their exact IDs.
    const assignedTier = entry?.tier ?? 'core';
    if (category !== (entry?.group.category ?? 'negotiation') ||
        (tier !== undefined && tier !== assignedTier)) {
      throw new Error(`Profile classification differs for ${id}`);
    }
    return [id, category, assignedTier, expected];
  });
  rows.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
  const visible = rows.filter(([id]) => index.has(id));
  if (digest(JSON.stringify(rows)) !== PROFILE_MAP.inventoryHash || visible.length !== index.size ||
      digest(JSON.stringify(visible)) !== PROFILE_MAP.publicInventoryHash) {
    throw new Error('Profiles require the complete pinned normative inventory with unique IDs and matching decisions');
  }
}

// Browsing a capability only returns rows. It never creates a profile claim.
export function selectCapability(vectors, name) {
  if (name !== 'identity') return selectProfiles(vectors, { profile: name }).vectors;
  validateInventory(vectors);
  return vectors.filter(v => index.get(v.id)?.group.owner === 'identity');
}

export function selectProfiles(vectors, { profile, tier = 'all', role = null }) {
  if (typeof profile !== 'string' || !profile) throw new Error('Missing profile');
  if (!['core', 'adversarial', 'all'].includes(tier)) throw new Error('Invalid profile tier');
  const seen = new Set();
  const profiles = profile.split(',').map(token => {
    const [id, version] = token.split('@');
    if (id === 'core') throw new Error('Core is a tier. Run --tier core for the 86 baseline tests.');
    if (id === 'identity') throw new Error('Identity, Proofs & Delegation is a capability filter. Use --tier core for the baseline.');
    if (!Object.hasOwn(PROFILES, id) || (version !== undefined && token !== `${id}@${PROFILES[id].version}`)) {
      throw new Error(`Invalid profile or version: ${token}`);
    }
    if (seen.has(id)) throw new Error(`Duplicate profile: ${id}`);
    seen.add(id);
    return { id, version: PROFILES[id].version };
  }).sort((a, b) => a.id < b.id ? -1 : 1);
  if (role !== null && (profiles.length !== 1 || !PROFILES[profiles[0].id].roles.includes(role))) {
    throw new Error('A role requires one profile that supports it');
  }
  validateInventory(vectors);
  const selected = vectors.filter(({ id }) => {
    const entry = index.get(id);
    if (!entry || (tier !== 'all' && entry.tier !== tier)) return false;
    return profiles.some(({ id: key }) => Object.hasOwn(entry.group.roles, key)
      && (role === null || entry.group.roles[key] === role));
  });
  for (const { id } of profiles) {
    if (!selected.some(v => Object.hasOwn(assignmentFor(v.id).group.roles, id))) {
      throw new Error(`No profile vectors for ${id} in the selected tier and role`);
    }
  }
  return {
    vectors: selected,
    selection: { profiles, tier, role, profileMapHash: PROFILE_MAP_HASH, profileMapVersion: PROFILE_MAP.version },
  };
}
