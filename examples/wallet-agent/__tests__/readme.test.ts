/** README.md against the example: its code is cut from the source, and what it says is printed is what is printed. */
import { readFileSync, readdirSync } from 'node:fs';
import { expect, it } from 'vitest';
import { SHEET } from '../../../src/agent/__tests__/helpers/world.js';
import { aTerminal, aWorld, requestIn } from './stand-in.js';

/** A file as text with LF line ends, as git checks it out on Windows too, where `core.autocrlf` writes CRLF. */
const read = (path: string): string => readFileSync(new URL(path, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const readme = read('../README.md');
const blocksOf = (language: string): string[] => [...readme.matchAll(new RegExp(`\`\`\`${language}\\n([^]*?)\`\`\``, 'g'))].map(([, block]) => block!);
const sources = ['agent.ts', 'keystore.ts', 'server.ts', 'terminal.ts', 'wallet.ts'].map((name) => read(`../src/${name}`));

/** The regions the source marks with `// <name>` and `// </name>`, less the indentation they share. */
const regions = sources.flatMap((source) => [...source.matchAll(/^( *)\/\/ <(\w+)>\n([^]*?)^ *\/\/ <\/\2>/gm)]
  .map(([, indent, , region]) => region!.split('\n').map((line) => line.replace(indent!, '')).join('\n')));

it('shows each marked region of the source, whole, and no other code', () => {
  expect(regions).toHaveLength(7);
  expect(blocksOf('ts').sort()).toEqual(regions.sort());
});

it('shows what the terminal says, line by line', async () => {
  const here = await aWorld();
  const at = await aTerminal(here);
  try {
    at.type('count_notes');
    await at.heard('count_notes answered');
    at.type('add_note {"text":"hello"}');
    const id = requestIn(await at.heard(SHEET));
    const code = here.wallet.approve(id);
    await fetch(`${here.wallet.kept.get(id)!.loopback}?request=${id}&code=${code}`);
    await at.heard('Saved. Notes: 1');
  } finally {
    await at.end();
    await here.server.close();
  }
  const asWritten = at.said.map((line) => line
    .replace(/did:key:\w+/, 'did:key:z6Mk...')
    .replace(here.server.url, 'http://localhost:3005/mcp')
    .replace(/(\/approve\/#).+$/, '$1...')
    .replace(/issued as \S+, by \S+, for \S+\./, "issued as <your DID>, by <the wallet's DID>, for <the server's DID>.")
    .replace(/until .+?\. If/, 'until 14:05:09. If'));
  expect(blocksOf('text')).toEqual([`${asWritten.join('\n')}\n`]);
});

it('names in its last table only words the agent says', () => {
  const library = readdirSync(new URL('../../../src/agent/', import.meta.url)).filter((name) => name.endsWith('.ts')).map((name) => read(`../../../src/agent/${name}`));
  const said = [...sources, ...library].join('\n');
  const rows = readme.slice(readme.indexOf('## If something goes wrong')).split('\n').filter((line) => line.startsWith('| `'));
  expect(rows).toHaveLength(11);
  for (const row of rows) {
    for (const words of /^\| `([^`]+)`/.exec(row)![1]!.split(/\.\.\.|: /)) expect(said, row).toContain(words.trim());
  }
});

it('has the wallet\'s DID in src/wallet.ts and nowhere else', () => {
  const holding = [...sources, readme].filter((text) => /did:web(vh)?:(?!\$|localhost|other)/.test(text));
  expect(holding).toEqual([read('../src/wallet.ts')]);
});
