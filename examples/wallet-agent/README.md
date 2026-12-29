# Wallet agent

Your agent calls an MCP server, and the server answers that it needs a grant from a person.
This example shows what the agent does next.
It gives the person a link to their wallet, waits for the answer, collects the grant, and makes the call again.

**The approval covers a scope.** The code is used once to collect the grant. Later calls in scope may use that grant until it expires or is revoked. For a purchase that needs individual approval, verify the precise payment terms separately. This example grants no payment authority.

It has two programs.
One is the agent, in a terminal where a chat with a model would be.
The other is a small server for it to call.
The wallet is a real one: [src/wallet.ts](src/wallet.ts) names it, and says how to check it.

## Run it

You need Node.js 22 or later, and a wallet you can open in a browser on the same computer.
If you have none yet, make one first, at the site that [src/wallet.ts](src/wallet.ts) names.

Start the server:

```bash
git clone https://github.com/decentralized-identity/kya-os-mcp.git
cd kya-os-mcp
npm install
npm run example:wallet-agent:server
```

It says where it is, and that it keeps used proofs and grants in memory, which is right for one server on your own computer.
Leave it running, and start the agent in a second terminal, in the same folder:

```bash
npm run example:wallet-agent
```

Type `add_note {"text":"hello"}` in the agent's terminal and press Enter.
Open the link it prints, and approve the request in your wallet.

The page says that it cannot confirm who runs this server.
That is true of every server on `localhost`: no wallet can reach your computer to read who it is.
You run this one yourself, so you can go on.

## The lines it prints

This is the whole of it, with two calls typed: `count_notes`, which needs no grant, and `add_note {"text":"hello"}`.

```text
Your agent is did:key:z6Mk.... Its key is new, and is kept in this computer's keystore.
The server at http://localhost:3005/mcp has these tools: count_notes, add_note.
Type a tool's name, then its arguments as JSON: add_note {"text":"hello"}
count_notes answered: Notes: 0
add_note needs your approval. The server asks for: notes:write
Open this link, read what it asks for, and approve it with your passkey:
  https://wallet.example/approve/#...
The link is open until 14:05:09. If the page shows you a code, type it here.
The grant is issued as <your DID>, by <the wallet's DID>, for <the server's DID>. This agent takes later grants only of that issuer.
You approved it. Calling add_note again, with your grant.
add_note answered: Saved. Notes: 1
```

- `did:key:z6Mk...` is your agent's own name, which the wallet shows you. A grant is made out to it, so a copy of the grant is of no use to another agent.
- `notes:write` is the scope the server asks for. The wallet asks you for that scope and nothing more.
- The link is open for ten minutes. You can type other calls while the agent waits.
- The agent shows who the grant says it is issued by, and takes later grants only of that issuer. Compare it with your wallet's name for you.
- The next `add_note` runs at once, under the same grant.

### The next start

The agent keeps its key and its grants in your computer's own keystore: the login keychain on macOS, the Credential Manager on Windows, and GNOME Keyring or KWallet on Linux.
When you start it again it is the same agent to your wallet, and a grant you gave still works until it ends.

A Linux computer without a desktop keeps them in the kernel's keyring, which is empty again after the computer restarts.
If the agent can use no keystore at all, it says so, and its key is gone when you stop it.

To make it a new agent, have it delete both:

```bash
npm run example:wallet-agent -- --forget
```

Your wallet lists the old agent's grants until you stop them or they end, but nobody can use one without the key.

### The code

When you approve, the wallet's page gives the agent a one-time code by itself, if the browser and the agent are on one computer.
If they are not, the page shows you the code.
Type it in the agent's terminal, and nowhere else.
Small or capital letters, spaces and hyphens make no difference.

The wallet of this example takes five wrong codes, and then closes the request.
A line that cannot be a code is not sent, so it costs no try.

### A grant of someone else

The agent keeps the DID of the first grant it takes, from one start to the next, and takes later grants of that DID only.
A grant of another DID is put to you at the terminal, with both DIDs, the wallet and the server, and is taken only if you type `yes`.
Anything else is no, and so is no answer within five minutes, when the terminal says that the question ran out and the next line you type is a call again.
If you changed wallet or recovered one, so that your DID is new, type `yes` once, and the agent takes grants of the new DID from then on.
If you did not, answer no: someone else may have answered the request first, and a grant of theirs would make the agent act as them.
The DIDs are what the grant says. The server checks the signature on every call, so a grant that names someone it was not issued by is one the server refuses.

## The server

Four things make a server take people's grants: a DID at its own address, the wallets it accepts, one store of used proofs, and a scope on the tool.

Its DID is the address it is called at, and its key is in the document it serves at `/.well-known/did.json`:

```ts
// The server's DID is the address it is called at, and its key is listed in the document served there.
const crypto = new NodeCryptoProvider();
const did = `did:web:${encodeURIComponent(new URL(origin).host)}`;
const identity = { did, kid: `${did}#key-1`, ...(await crypto.generateKeyPair()) };
const document = buildDidWebDocument({ ...identity, createdAt: new Date().toISOString() });
```

The rest is in one place:

```ts
// One for the process: an agent's proof is good for one call, whichever connection it comes by.
const nonceCache = new MemoryNonceCacheProvider();
const kyaos = createKyaOsMiddleware({ identity, nonceCache, delegation: { trustedRootWallets: wallets, fetchProvider } }, crypto);

const notes: string[] = [];
const addNote = kyaos.wrapWithDelegation('add_note', { scopeId: 'notes:write' }, async ({ text }) => {
  notes.push(String(text));
  return said(`Saved. Notes: ${notes.length}`);
});

function notesServer(): McpServer {
  const server = new McpServer({ name: 'notes', version: '1.0.0' });
  server.registerTool('count_notes', { description: 'How many notes there are.', inputSchema: {} }, async () => said(`Notes: ${notes.length}`));
  server.registerTool('add_note', { description: 'Keeps a note.', inputSchema: { text: z.string() } }, toMcpToolCallback(addNote));
  return server;
}
```

`fetchProvider` is there for the tests, and you can leave it out.

A server you put to use differs in three ways:

- It has a public https address, so the wallet reads its document and checks that the request is the server's own.
- It keeps its key. This one makes a new key each time it starts.
- If it runs as more than one process, they share one store of used proofs, with an atomic `consume()`.

If you have a public address that leads to port 3005 on your computer, give it to both programs:

```bash
npm run example:wallet-agent:server -- https://notes.example.com
npm run example:wallet-agent -- https://notes.example.com/mcp
```

## An agent of your own

```bash
npm install @kya-os/mcp @modelcontextprotocol/sdk @napi-rs/keyring
```

You need `@kya-os/mcp` 1.31.0 or later, which has `onIssuerChange`.
Copy [src/agent.ts](src/agent.ts), [src/keystore.ts](src/keystore.ts) and [src/issuer-question.ts](src/issuer-question.ts), which hold the code below, and write your own host in place of [src/terminal.ts](src/terminal.ts).

### 1. The agent's key

```ts
const crypto = new NodeCryptoProvider();
const kept = await openKept(crypto, keystore);
```

Keep the key for as long as the agent should be one agent to the person.
A new key is a new agent, and the person has to approve it again.

[src/keystore.ts](src/keystore.ts) keeps it in the operating system's keystore, by way of [`@napi-rs/keyring`](https://www.npmjs.com/package/@napi-rs/keyring):

```ts
/** The agent's key from the keystore, or a new one that the keystore then keeps, with the grants made out to it. */
export async function openKept(crypto: CryptoProvider, keystore: Keystore | undefined): Promise<Kept> {
  try {
    if (keystore !== undefined) {
      const before = await keystore('key').getPassword();
      const identity = before === null ? await newKeyIn(keystore, crypto) : identityIn(before);
      return { identity, key: before === null ? 'new' : 'as before', ...(await grantsOf(keystore, identity.did)) };
    }
  } catch (error) {
    if (error instanceof KeystoreError) throw error;
  }
  // There is no keystore, or it is locked. The key stays in memory: a file is no place for it.
  return { identity: await generateIdentity(crypto), key: 'in memory', grants: [], keep: async () => undefined };
}
```

Never keep the key in a file or an environment variable, where a backup, a commit or a program that reads files finds it.
A keystore does not protect it from a program that runs as you and asks for it.

### 2. The connection

```ts
const client = new Client({ name: 'wallet-agent', version: '1.0.0' });
await client.connect(new StreamableHTTPClientTransport(new URL(serverUrl), { fetch: refusalReadingFetch() }));
```

Some servers stand behind a gateway that answers HTTP 401 before the server sees the call.
The MCP client drops the body of a 401, and `refusalReadingFetch` keeps what it says the server needs.

### 3. The agent

```ts
// Where no address can be opened on this machine, the person types the code.
const loopback = await openLoopback().catch(() => undefined);

// A grant of another issuer than the first is put to the person at the terminal, and is not taken on any answer but yes.
const questions = createIssuerQuestions();
const agent = createGrantAgent({
  identity: kept.identity,
  grants: kept.grants,
  issuer: kept.issuer,
  crypto,
  serverUrl,
  wallets: [wallet],
  name: 'Wallet agent example',
  loopback: loopback?.address,
  onIssuerChange: questions.ask,
  fetchProvider,
  send: (request) => client.request(request, ResultSchema),
});
```

- `wallets` lists the wallets your agent may go to. Where the server accepts none of them, nobody is asked.
- `name` is the agent's word for itself, which the wallet shows beside the agent's DID. Characters a wallet refuses are left out for you.
- `loopback` is where the wallet's page brings the code.
- `onIssuerChange` is asked when a grant is of another issuer than the first this agent took, and for the first grant too, with `was` then `undefined`. It gets the server, the wallet and both DIDs. Answer true only on the person's word, and make no the default. A throw, a late answer (`issuerAnswerMs`, five minutes, at most 2147483647) and anything but true are no. It gets a second argument, an `AbortSignal` that fires when the time is up, so that a question put to the person can be taken back. Without it, a grant of another issuer is refused, and the first grant is taken.
- `agent.issuer` is the DID of the person whose grants the agent takes. It is what a grant says: the server checks the signature on every call, and refuses a grant that names someone it was not issued by. Keep it with `agent.grants`, and give both back as `issuer` and `grants` when you build the agent again with the same key, as `kept` does here.

### 4. A call

Make every call with `agent.request({ method: 'tools/call', params: { name, arguments } })`.
It comes back at once, with one of these:

| `state` | Meaning | Your agent |
| --- | --- | --- |
| `answered` | The server's own answer, a tool's error included. | Uses it. |
| `approval-needed` | A person has to approve first. | Shows the link, waits, and makes the same call again. |
| `tool-needed` | The server names its tools only to an agent that holds a grant. | Calls the tool it wants by name. |
| `not-allowed` | The person was asked for this and left it out of the grant. Nobody is asked again. | Tells the person which scopes, and asks again only on their word, with `agent.request(call, { askAgain: true })`. |
| `refused` | The server did not take the grant the agent holds: it was stopped, has ended or does not hold. | Tells the person, and tries again. If the server refuses it again, the answer is `approval-needed`. A new grant, which the server never took, is first tried for half a minute. |
| `refused`, with `unchecked: true` | The server could not check the call just then, with a grant or without. A grant the agent holds may be good, and the agent keeps it. | Says so, and tries again in a moment. Where the server could not check the grant for five minutes, the answer is `approval-needed`. To have the person asked sooner, on their word, make the call with `{ askAgain: true }`. Where it could not check the proof beside the grant, nobody is asked. |

The agent checks that the server itself signed what it asks for before it goes to the wallet.
It adds the grant and a new proof to each call in `params._meta`, so a model that writes the arguments sees neither.

### 5. The link

Show `approval.url` whole, with the scopes in `approval.scopes`, where the person already talks to your agent.
It is a page of the server's own where the server has one, which leads on to the wallet, and the wallet's page otherwise. `approval.walletUrl` is always the wallet's.
Do not shorten it or wrap it in another address.
A server's answer can hold links of its own, `authorizationUrl` and `approvalUrl`: do not take one from there. The agent has checked the one in `approval.url`.

### 6. The wait

```ts
/** Waits until the person has answered at the wallet, and says what came of it. */
async function answerTo(approval: GrantApproval): Promise<CollectOutcome> {
  // Once the person approves, the wallet's page brings the one-time code to the loopback address.
  let code: string | undefined;
  const listen = (): void => void loopback?.codeFor(approval.id).then((brought) => (code = brought));
  listen();
  for (;;) {
    const outcome = await collect(approval, code);
    if (outcome.state === 'held' || outcome.state === 'ended') return outcome;
    // The page has made a new code since. The wallet takes few wrong ones, so the old one is sent once.
    if (outcome.state === 'code-wrong') {
      code = undefined;
      listen();
    }
    await sleep(pollMs);
  }
}

/** Asks the wallet once. One that cannot be reached is asked again until the request ends. */
async function collect(approval: GrantApproval, code?: string): Promise<CollectOutcome> {
  try {
    return await approval.collect(code);
  } catch (error) {
    const passing = error instanceof GrantAgentError && error.fault === 'wallet_unavailable';
    if (!passing || Date.now() / 1000 > approval.expires) throw error;
    return { state: 'waiting' };
  }
}
```

Ask at most once a second.
Give a code the person types to `approval.collect(code)`.

| `state` | Meaning |
| --- | --- |
| `waiting` | The person has not answered. |
| `code-needed` | The person approved, and the wallet wants the code. |
| `code-wrong` | That was not the code, and one try is spent. |
| `code-unreadable` | That is no code. It was not sent. |
| `held` | The agent holds the grant. Make the same call again. |
| `ended` | The request is over, and `why` says how: `declined`, `expired`, `ended` or `unknown`. |

After `ended`, tell the person, and ask again only when they want to go on.

## The end of a grant

A grant ends at the time it states, and `agent.grants` has that time as `expires`.
The person can stop it sooner in their wallet, which can take a few minutes to reach the server.
The server then refuses the next call, and the agent says so.

The agent keeps the issuer of its first grant after the grant has ended, and asks the person about any other.
Where it is given grants for several servers, only the grants for the server it calls count.
It is kept for good once the server has taken a call under a grant of it, so a grant that names a false issuer, which the server refuses, leaves nothing behind.
When you restore a grant, the agent reads its issuer from the VC-JWT, even for grants saved before the agent stored an `issuer` field.
If the issuer claims are missing or disagree with each other or the saved `issuer`, `createGrantAgent` throws a `TypeError` before sending anything.
Recover the original grant from trusted storage or ask the person for a fresh grant.
Where you restore grants of more than one issuer, the agent takes those of the oldest grant's issuer, by the order of the list, and keeps the others without sending them.
A call that only a newer grant of another issuer covers asks the person again, and that grant stays set aside, even when the first has ended or been refused, until the host says yes to its issuer or gives it.

## Rules for your agent

- Never open either page in a browser your agent drives, and never approve for the person.
- Never ask for a passkey, a password or a recovery code. The one code to ask for is the one the wallet's page shows after the approval.
- Never print the key, a grant or a proof in a log, or in anything the model reads.
- Never make calls in a loop with a grant the server refused.

## If something goes wrong

| The agent says | What happened | Do this |
| --- | --- | --- |
| `No server answers at ...` | Nothing listens at that address. | Start the server, or check the address. |
| `Call this server at ...` | The address leads to the server, but not to its MCP path. | Use the address it names. |
| `The server says it is ..., which names ...` | The server's DID names another host than the one you called, such as `localhost` when you called `127.0.0.1`. | Call the server at the host it names. A server whose DID names no host cannot ask a person at all. |
| `signed no request for this agent` | The server did not sign a request for a wallet. | Its own log says why. |
| `takes grants of no wallet this agent may go to` | The server accepts other wallets than the one in `src/wallet.ts`. | Nobody was asked. Use a server that accepts your wallet. |
| `cannot be asked: its DID document names no address for grant requests` | The wallet does not take such requests. | Check the DID in `src/wallet.ts`. |
| `cannot be asked: its DID document could not be read` | The wallet's DID document did not come within five seconds, or did not hold. | Type the line again in a moment. If it stays, check the DID in `src/wallet.ts`. |
| `cannot be asked: it could not be reached` | The wallet did not answer. | Type the line again in a moment. |
| `is not a JSON object` | The arguments were not JSON, so nothing was called. | Type them as in `add_note {"text":"hello"}`. |
| `was not accepted, or not in time` | The grant is of another issuer than the first this agent took, and the person did not say yes, or there was no one to ask. | Check that the issuer is you. If it is, type the line again for a new link, answer yes, or build the agent anew with `issuer`. If it is not, someone else answered the request. |
| `The server refused the grant` | The grant was stopped or has ended. | Type the line again. If the server still refuses it, you get a new link. |
| `The server could not check the call just now` | The server could not read the wallet's list or a DID document, or look up whether the call was made before. Its own log says why. | Type the line again in a moment. Any grant you gave is kept. |
