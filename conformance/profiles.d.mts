type Tier = 'core' | 'adversarial' | 'all';
type Vector = { id: string; category: string; expected: string; tier?: string };
export interface Profile {
  readonly label: string;
  readonly version: string;
  readonly roles: readonly string[];
  readonly kind: string;
  readonly scope: string;
  readonly status: string;
  /** Number of published decisions selected by this profile. */
  readonly count: number;
}
interface Group {
  readonly category: string;
  readonly owner: string;
  readonly topics?: readonly ('webvh' | 'request-proof' | 'response-binding')[];
  readonly roles: Readonly<Record<string, string>>;
  readonly document: string;
  readonly section: string;
  readonly title: string;
  readonly core: readonly string[];
  readonly adversarial: readonly string[];
}
export const PROFILES: Readonly<Record<string, Profile>>;
export const PROFILE_MAP_HASH: string;
export const PROFILE_MAP: Readonly<{
  version: string;
  profiles: typeof PROFILES;
  groups: readonly Group[];
  suiteVersion: string;
  vectorSetHash: string;
  coreVectorSetHash: string;
  inventoryHash: string;
  publicInventoryHash: string;
}>;
export interface ProfileSelection {
  profiles: { id: string; version: string }[];
  tier: Tier;
  role: string | null;
  profileMapHash: string;
  profileMapVersion: string;
}
export function assignmentFor(id: string): { group: Group; tier: Exclude<Tier, 'all'> };
export function validateInventory(vectors: readonly Vector[]): void;
export function selectCapability<T extends Vector>(vectors: readonly T[], name: string): T[];
interface ProfileOptions {
  profile: string;
  tier?: Tier | undefined;
  role?: string | null | undefined;
}
export function selectProfiles<T extends Vector>(vectors: readonly T[], options: ProfileOptions): {
  vectors: T[];
  selection: ProfileSelection;
};
