import { expect, it } from 'vitest';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { createGrantFixtures, DEFECTS } from '../person-grant-fixtures.js';

it('reuses signed lists within one run and isolates control grants, nonces and independent runs', async () => {
  const provider = new NodeCryptoProvider();
  const server = 'did:web:shop.example';
  const prepare = await createGrantFixtures(provider, server);
  const control = await prepare();
  const probes = [control];
  for (const defect of DEFECTS) probes.push(await prepare(defect));

  expect(probes).toHaveLength(23);
  expect(new Set(probes.map(p => p.kit.listFetch)).size).toBe(2);
  expect(new Set(probes.map(p => p.kit)).size).toBe(3);
  expect(probes.slice(1).some(p => p.grant === control.grant)).toBe(false);
  const nonces = probes.flatMap(p => p.proof ? [p.proof.meta.nonce] : []);
  expect(nonces).toHaveLength(22);
  expect(new Set(nonces).size).toBe(nonces.length);

  const next = await createGrantFixtures(provider, server);
  const other = await next();
  expect(other.kit.listFetch).not.toBe(control.kit.listFetch);
  expect(other.grant).not.toBe(control.grant);
});
