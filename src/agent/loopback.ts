/** Stub. */
export type LoopbackReturn = { readonly state: 'approved'; readonly code: string } | { readonly state: 'declined' };
export interface Loopback {
  readonly address: string;
  returnFor(id: string): Promise<LoopbackReturn>;
  close(): Promise<void>;
}
export async function openLoopback(): Promise<Loopback> {
  return { address: 'http://127.0.0.1:9/stub', returnFor: async () => ({ state: 'declined' }), close: async () => undefined };
}
