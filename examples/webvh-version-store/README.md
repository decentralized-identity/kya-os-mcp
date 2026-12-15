# did:webvh version store

A verifier holds every did:webvh log to the last version of it that it has seen, so a server that serves an older log, from before a key was rotated out or before the DID was deactivated, gets the DID refused (SPEC-ENTITY-CARD.md §5.5).
By default the versions live in the process's memory, so a restart, or a second process, has none, and takes the older log.
The same holds for status lists, whose newest time the store keeps too (see Status lists below): after a restart on the in-memory store, an older list is taken again for what is left of its window.
A deployment of more than one process, or one that restarts, keeps them in storage every process shares and that outlives them.

This example keeps them in Postgres, in Redis and in Cloudflare Durable Objects, and checks each store with the contract in `@kya-os/mcp/delegation/testing`.

| File | Shows |
| --- | --- |
| `src/postgres.ts` | The table, and records over a `pg` pool |
| `src/redis.ts` | Records over a node-redis client, with a Lua compare-and-set |
| `src/durable-object.ts` | A Durable Object that keeps one DID's record |
| `src/durable-object-records.ts` | Records over the objects of that class, one for each DID |
| `scripts/check-*.ts` | The contract run against each store |
| `scripts/unchanged-record.ts` | What each store's compare-and-set answers for a record that is the version to keep already |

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
- Compare where you write, even when there is nothing to write.
  When the record kept is the version to keep already, `compareAndSet` may answer `true` and write nothing, and most calls are of that kind, since most logs have not changed since a verifier last saw them.
  It still compares the record where a write would go: an answer of `true` from a replica or a cache that is behind lets a rolled-back log be taken.
- Throw, or reject, when the storage fails.
  A `compareAndSet` that answers `true` without keeping the record leaves the older version in it, and a log rolled back to that version is then taken.

So these do not work:

| Storage | Why |
| --- | --- |
| Cloudflare KV, or any store with no compare-and-set | Two verifiers both write, and the last write wins, whichever log it is |
| A TTL, or an eviction policy that can drop the records | A forgotten DID can be rolled back |
| A `WebvhVersionsSeen` made for each request | It has seen nothing, so it takes any log |

## Status lists

The store also keeps the newest time of each status list a verifier accepts, so that a list from before one it has seen is refused.
A list's proof does not tell versions apart: an earlier version, signed before a credential was revoked, still verifies, and its window only bounds how long it may be served.
Only a reader that verifies a list's proof keeps a time: the Card's revocation checker given `verifyStatusList`, the reader `withKyaOs` builds, and the cheqd status list resolver.
`withKyaOs` gives its reader the store you set as `delegation.didWebvh.versionsSeen`, so a deployment that keeps DID versions in shared storage keeps list times there with no other change.
A checker or resolver you build yourself takes `versionsSeen`.

- A list states one time, its `validFrom`, or its `issuanceDate` when it states no `validFrom`.
  A list that states none keeps nothing, and is read as before.
- The time is kept under the list's signer and its URL together, so that whoever serves a list at a URL cannot set the time of another signer's list there.
- An older time is refused as `status_unavailable`, which is transient.
  A time equal to the one kept is taken.
- A cache or a replica that is behind serves the older list for about a minute after each new one.
  So the verifier also holds the newest list it accepted for as long as that list's own window runs, and answers an older copy from it: a credential revoked in the newer list stays refused, and a good one is not.
  It holds at most 256 lists and 8 MiB of them, dropping the one held longest.
  A list of the same time replaces the one held, as the latest accepted is the one that has seen the most revocations.
  A held list answers only while it passes what the arriving one passed, and a held list that does not is treated as not held.
  A list it does not hold, as after a restart, is refused when the store has seen a newer time.
- A store that cannot be read, or does not answer within the verifier's `dependencyTimeoutMs`, refuses the list as `status_unavailable`, with the failure in the operator's log, one line for each check it fails, and none of it in the reason.
  The call is given the same `signal` as a DID's, aborted when the last check waiting on it gives up.
- The store is asked once for each list that arrives, and not again for the very list a reader hands back from its cache while it is held.

What this does not catch:

- Two lists with the same time.
  An issuer that revokes a credential inside one signing window signs again and changes the bits, not the time.
  An older copy with the same time is still taken until the window ends.
- A list whose time a store forgot.
  The store in memory keeps up to 16,384 lists (`maxLists`), and when it is full it forgets the one it has held longest.
  Someone who can have the verifier read lists of many signers or URLs can push other lists out, as a flood of DIDs can push other DIDs out of their bound.
  The first list it forgets is logged once.
  A store over records forgets none.
- A restart on the in-memory store.
  It has seen nothing, so the older log, and the older list, are taken, as the first paragraph says.

`createWebvhVersionStore` keeps a list's time as a record beside the DIDs': under a key that begins `statuslist:`, which no DID's does, with a `number` of 1, a `versionId` that is the time in epoch milliseconds as text, and `deactivated` false.
The records you already have need no change, and a column of 32-bit integers holds them.
A store you write yourself adds `admitStatusList(key, time)`: refuse a time older than the one kept, and keep the time in one step, as `admit` does for a log.
The contract in `@kya-os/mcp/delegation/testing` checks it, and skips those checks, saying so, for a store that has none; the verifier then keeps list times in the process's memory.

## What the records cost

The records grow by one for each DID whose log passes the method's checks, and by one for each status list a verifier accepts that states a time, and they never shrink.
The store keeps a DID's record whoever presented the DID and whatever the verifier then decides of it.
A DID whose delegation the verifier refuses, or that its policy turns away, is kept all the same, since a server that later serves an older log of it is rolling it back.
A longer log adds nothing: a DID has one record, which is replaced as its log grows.

A record is the DID, its last version's `number` and `versionId`, and whether it is deactivated: about 130 bytes of data for a DID of 75 characters.
Measured over 100,000 such records, one weighs about 300 bytes in Postgres 14, the row and its place in the primary key index together, and about 290 bytes in Redis 8.
So a million DIDs take about 300 MB in either.
In Durable Objects each DID is an object of its own, and this example did not measure what one weighs.

The store in memory, `WebvhVersionsSeen`, is bounded, since a process's memory must be: it keeps the pinned roots, up to 65,536 deactivated DIDs and up to 16,384 others, unless it is given other bounds, and forgets the rest.
A DID it forgets can be rolled back.
A store over records has no bound for that reason, and its storage must drop no record.

A DID costs its controller nothing to make, and the verifier's limits bound the work of one resolution, not how many DIDs it resolves over time.
So whoever can have the verifier resolve a DID of their choosing can add a record with each one.
An operator therefore does two things:

- Watches the count of records, and how fast it grows: `SELECT count(*) FROM webvh_versions_seen` in Postgres, the keys under the prefix in Redis, and the objects of the class in Durable Objects.
- Bounds who can have the verifier resolve a DID, by authenticating or rate-limiting a caller before the verifier resolves the DIDs it names.

## Postgres

`src/postgres.ts` keeps a row for each DID in `webvh_versions_seen`.
The insert does nothing when the DID has a row, and the update changes the row only while it holds the version read, so each compare-and-set is one statement.
When the row read is the version to keep already, the statement is a comparison that writes nothing: an update that changes nothing would still write a new version of the row, and its WAL, for vacuum to clear later.
Measured over 100 resolutions of one unchanged log, the update wrote 100 row versions and about 11 kB of WAL, and the comparison wrote none.
The comparison answers only on the primary, and throws on a standby, which can be behind.
`number` is an `integer`, which `pg` reads as a JavaScript number; a `bigint` column reads as a string, which the store refuses.
Point the pool at the primary.

## Redis

`src/redis.ts` keeps a hash for each DID and compares and sets it in one Lua script, which Redis runs whole.
When the hash holds the version to keep already, the script answers that it is kept and writes nothing, so nothing is added to the append-only file or sent to the replicas.
The script's first line, `#!lua`, makes it one that may write, which Redis 7 and later run on the primary alone: a read-only replica refuses it before it reads the hash.
Without that line a replica runs the script as far as its first write, so it would answer from its own older hash whenever nothing is written.
Redis 6 and earlier refuse a script that begins with it.
Point the client at the primary, and keep the records from being lost:

- `maxmemory-policy noeviction`, or a `volatile-*` policy, since the records have no TTL and `allkeys-*` policies evict them.
- AOF persistence: `appendfsync always` loses no write on a crash, and `everysec` can lose the last second of them.
- Redis replicates asynchronously, so a failover can lose the records written last.

## Durable Objects

`src/durable-object.ts` is a Durable Object class that keeps one DID's record, and the Worker names one object for each DID, so the calls for one DID go to one object and other DIDs never wait on it.
A Durable Object delivers no other call while one waits on its storage, so `compareAndSet`'s read and write are one step as long as nothing else is awaited between them.
A timer or a `fetch` between them breaks that, and the contract's checks of logs admitted at once fail.
When the record kept is the version to keep already, the object has compared it where it is written, and writes nothing.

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

The contract admits logs through a store, and a store over one server never reads behind its record, so the contract cannot see what `compareAndSet` answers for a record behind the one kept.
`scripts/unchanged-record.ts` checks the records for that: a compare-and-set of the record kept, as the version to keep, answers `true`; one of a record behind it answers `false` and keeps the record; and a deactivation of the version kept is written.
For Postgres it also checks, by the row's `xmin` and `ctid`, that the first of these wrote nothing.

To run the checks in this folder, against a database and a Redis server they may write to:

```sh
npm install
DATABASE_URL=postgres://localhost/webvh npm run check:postgres
REDIS_URL=redis://localhost:6379 npm run check:redis
npm run check:durable-object
```

`check:durable-object` runs the object in workerd, the Workers runtime, through Miniflare, and needs no account.
