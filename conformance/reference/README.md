# The reference suite

This directory is not normative.
It holds the reference suite: what the reference implementation in this repository reports where the KYA-OS specifications leave a Verifier more than one answer.
The normative suite is `conformance/vectors/`, and it governs: an implementation conforms when it passes every vector there, and one that fails only vectors of this directory still conforms.

The reference suite is versioned with `@kya-os/mcp`, not with the specifications.
Where it and a specification differ, the specification takes precedence, and the reference suite is the one to change.
Its files are not hashed into `conformance/SUITE-MANIFEST.json`, and the suite's vector count does not count them.

## What it holds

Each file overlays the vector file of `conformance/vectors/` it names as `overlays`, of the same `version` and `category`.
`reports` gives, for a vector of that file, `referenceReport`: the report the reference gives of its Card, where the vector's `expectedReport` holds the Card to less.
In `entity-card-attestation.json`, that is each code as the reference gives it, where the normative vector lists the codes a Verifier may give, and `didResolutions`, where the reference resolves no DID for the Card.
`vectors` holds whole, with the reference's report as their `expectedReport`, the vectors that test no more than the reference's answers, which the normative suite does not hold.
In `entity-card-attestation.json`, those are the order in which the reference makes the checks of SPEC-ENTITY-CARD.md §4.1.2, which of several codes it gives, and which failed candidate a requirement reports.

## Running it

`pnpm run conformance --reference` runs the normative suite and this one through the reference adapter.
An adapter's own harness runs it with `loadReferenceVectors()` (`conformance/loader.ts`) in place of `loadVectors()`.
A vector with a `referenceReport` passes only when the report matches both its `expectedReport` and its `referenceReport`.
`python3 conformance/attestation_codes.py --reference` holds this suite's attestation vectors to a second reading of the specification, which gives the reference's codes.

`pnpm run conformance:generate:card-attestation` writes `entity-card-attestation.json` here and in `conformance/vectors/`, the same bytes on every run.
CONFORMANCE.md, "The normative suite and the reference suite", says what each suite holds a Verifier to.
