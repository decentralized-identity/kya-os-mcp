# did:webvh version store

A verifier holds every did:webvh log to the last version of it that it has seen, so a server that serves an older log, from before a key was rotated out or before the DID was deactivated, gets the DID refused (SPEC-ENTITY-CARD.md §5.5).
By default the versions live in the process's memory, so a restart, or a second process, has none, and takes the older log.
A deployment of more than one process, or one that restarts, keeps them in storage every process shares and that outlives them.

This example keeps them in Postgres, in Redis and in Cloudflare Durable Objects, and checks each store with the contract in `@kya-os/mcp/delegation/testing`.

| File | Shows |
| --- | --- |
| `src/postgres.ts` | The table, and records over a `pg` pool |
| `src/redis.ts` | Records over a node-redis client, with a Lua compare-and-set |
| `src/durable-object.ts` | A Durable Object that keeps one DID's record |
| `src/durable-object-records.ts` | Records over the objects of that class, one for each DID |
| `scripts/check-*.ts` | The contract run against each store |

## Make a store

`createWebvhVersionStore` makes a `WebvhVersionStore` from two calls over your storage: `read`, the record kept for a DID, and `compareAndSet`, which keeps a new record only while the record kept is still the one read.
The store holds each log to the record, writes the log's last version with a compare-and-set, and reads again when another verifier changed the record first.

```ts
import pg from 'pg';
import { RuntimeFetchProvider, createWebvhVersionStore } from '@kya-os/mcp';
import { postgresWebvhVersionRecords } from './src/postgres.js';

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const versionsSeen = createWebvhVersionStore(postgresWebvhVersionRecords(pool));

const fetchProvider = new RuntimeFetchProvider({ didWebvh: { versionsSeen } });
```

`withKyaOs` takes it as `delegation.didWebvh.versionsSeen`, `resolveCard` as `didWebvh.versionsSeen`, and `DidWebvhResolver` as `versionsSeen`.
Give every verifier of the process the same store, so that calls for one DID made at once are made once.

## Rules for the records

- Keep one record for each DID: its last version's `number`, `versionId` and `deactivated`.
- Make `compareAndSet` one step: a conditional insert or update, a transaction, or a script the storage runs whole.
  A read and then a write, as two calls, lets two forks of one DID both be taken.
- Read where `compareAndSet` writes.
  A read from a replica or a cache can be behind; the store then fails the call, and the DID is refused as unavailable, until the read catches up.
- Never remove or expire a record.
  A DID whose record is gone can be rolled back.
- Throw, or reject, when the storage fails.
  A `compareAndSet` that answers `true` without keeping the record leaves the older version in it, and a log rolled back to that version is then taken.

So these do not work:

| Storage | Why |
| --- | --- |
| Cloudflare KV, or any store with no compare-and-set | Two verifiers both write, and the last write wins, whichever log it is |
| A TTL, or an eviction policy that can drop the records | A forgotten DID can be rolled back |
| A `WebvhVersionsSeen` made for each request | It has seen nothing, so it takes any log |

## Postgres

`src/postgres.ts` keeps a row for each DID in `webvh_versions_seen`.
The insert does nothing when the DID has a row, and the update changes the row only while it holds the version read, so each compare-and-set is one statement.
`number` is an `integer`, which `pg` reads as a JavaScript number; a `bigint` column reads as a string, which the store refuses.
Point the pool at the primary.

## Redis

`src/redis.ts` keeps a hash for each DID and compares and sets it in one Lua script, which Redis runs whole.
Point the client at the primary, and keep the records from being lost:

- `maxmemory-policy noeviction`, or a `volatile-*` policy, since the records have no TTL and `allkeys-*` policies evict them.
- AOF persistence: `appendfsync always` loses no write on a crash, and `everysec` can lose the last second of them.
- Redis replicates asynchronously, so a failover can lose the records written last.

## Durable Objects

`src/durable-object.ts` is a Durable Object class that keeps one DID's record, and the Worker names one object for each DID, so the calls for one DID go to one object and other DIDs never wait on it.
A Durable Object delivers no other call while one waits on its storage, so `compareAndSet`'s read and write are one step as long as nothing else is awaited between them.
A timer or a `fetch` between them breaks that, and the contract's checks of logs admitted at once fail.

Bind the class in the Worker's configuration and export it from the Worker:

```jsonc
{
  "durable_objects": {
    "bindings": [{ "name": "WEBVH_VERSIONS_SEEN", "class_name": "WebvhVersionSeen" }]
  },
  "migrations": [{ "tag": "v1", "new_sqlite_classes": ["WebvhVersionSeen"] }]
}
```

```ts
import { createWebvhVersionStore } from '@kya-os/mcp';
import type { WebvhVersionSeen } from './durable-object.js';
import { durableObjectWebvhVersionRecords } from './durable-object-records.js';

export { WebvhVersionSeen } from './durable-object.js';

/** The store over the objects `env` binds, to pass as `didWebvh.versionsSeen`. */
export function versionsSeenOf(env: { WEBVH_VERSIONS_SEEN: DurableObjectNamespace<WebvhVersionSeen> }) {
  return createWebvhVersionStore(durableObjectWebvhVersionRecords(env.WEBVH_VERSIONS_SEEN));
}
```

## Check a store

`evaluateWebvhVersionStoreContract` checks a store against what a verifier needs of it: that it refuses older logs and forks, keeps a deactivation, takes one of several forks admitted at once, shares what it keeps, and fails when its storage fails.
It runs under any test framework, or none, and leaves the records it makes, each for a DID of the run's own.

```ts
import { createWebvhVersionStore } from '@kya-os/mcp';
import { assertWebvhVersionStoreContract, evaluateWebvhVersionStoreContract } from '@kya-os/mcp/delegation/testing';

const report = await evaluateWebvhVersionStoreContract(() => createWebvhVersionStore(postgresWebvhVersionRecords(pool)), {
  createFailingStore: () => createWebvhVersionStore(postgresWebvhVersionRecords(closedPool)),
});
assertWebvhVersionStoreContract(report);
```

The checks that admit logs of one DID at once fail a store that reads and writes in two steps on most runs, but a pass does not prove a store atomic, so build `compareAndSet` as one step either way.

To run the checks in this folder, against a database and a Redis server they may write to:

```sh
npm install
DATABASE_URL=postgres://localhost/webvh npm run check:postgres
REDIS_URL=redis://localhost:6379 npm run check:redis
npm run check:durable-object
```

`check:durable-object` runs the object in workerd, the Workers runtime, through Miniflare, and needs no account.
