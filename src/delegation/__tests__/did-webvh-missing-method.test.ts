/**
 * A did:webvh DID where `didwebvh-ts` cannot be loaded, as where an install or a bundle left it out:
 * the DID is refused as unavailable before anything is read, the reason says what did:webvh needs,
 * and the next resolution tries the import again. No declaration the library publishes names the
 * package, so a project without it typechecks against them.
 */

import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { describe, expect, it, vi } from 'vitest';
import type { FetchProvider } from '../../providers/base.js';
import { DidWebvhResolver } from '../did-webvh-resolver.js';
import { WebvhVersionsSeen } from '../did-webvh-seen.js';

/** How many times the library has tried to import `didwebvh-ts`. */
const imports = vi.hoisted(() => ({ count: 0 }));

vi.mock('didwebvh-ts', () => {
  imports.count += 1;
  throw new Error("Cannot find package 'didwebvh-ts'");
});

const DID = 'did:webvh:QmScid:agent.example.com';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');

describe('a did:webvh DID where didwebvh-ts cannot be loaded', () => {
  it('is refused as unavailable before anything is read, with a reason that says what did:webvh needs, and tried again after', async () => {
    const fetch = vi.fn();
    const provider = { fetch, resolveDID: vi.fn(), fetchStatusList: vi.fn(), fetchDelegationChain: vi.fn() } as unknown as FetchProvider;
    const resolver = new DidWebvhResolver(provider, { versionsSeen: new WebvhVersionsSeen() });
    expect(await resolver.resolve(DID)).toBeNull();
    expect(resolver.lastFailure(DID)).toMatchObject({
      cause: 'unavailable',
      detail:
        'The DID could not be resolved: did:webvh needs the didwebvh-ts package, which declares Node 22.12.0 or later, ' +
        'and it could not be loaded; its error is logged',
    });
    expect(fetch).not.toHaveBeenCalled();
    expect(await resolver.resolve(DID)).toBeNull();
    expect(imports.count).toBe(2);
  });
});

describe('the declarations the library publishes', () => {
  it('name didwebvh-ts nowhere, so a project without the package typechecks against them', { timeout: 60_000 }, () => {
    const configFile = ts.readConfigFile(resolve(ROOT, 'tsconfig.json'), ts.sys.readFile);
    const parsed = ts.parseJsonConfigFileContent(configFile.config, ts.sys, ROOT);
    const program = ts.createProgram(parsed.fileNames, { ...parsed.options, noEmit: false, emitDeclarationOnly: true });
    const naming: string[] = [];
    let emitted = 0;
    program.emit(
      undefined,
      (name, text) => {
        emitted += 1;
        if (/(?:\bfrom\s*|\bimport\s*\(\s*)["']didwebvh-ts["']/.test(text)) naming.push(relative(ROOT, name));
      },
      undefined,
      true,
    );
    expect(emitted).toBe(parsed.fileNames.filter((name) => name.endsWith('.ts')).length);
    expect(naming).toEqual([]);
  });
});
