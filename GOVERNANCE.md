# Governance

## Project Role

This repository is the **DIF TAAWG protocol reference implementation** for the KYA-OS (Know Your Agent Operating System) protocol's MCP binding. KYA-OS is the agent identity, authorization, and observability protocol; this repo provides the TypeScript implementation of its MCP binding — cryptographic identity, delegation chains, and non-repudiation proofs over Model Context Protocol. The wire format is specified in [`SPEC.md`](./SPEC.md) (the KYA-OS specification, version 1.0.0).

## Maintainers

| Name        | GitHub                                 | Email                  | Role                       |
| ----------- | -------------------------------------- | ---------------------- | -------------------------- |
| Dylan Hobbs | [@H0BB5](https://github.com/H0BB5)     | dylan.hobbs@vouched.id | Initial Maintainer, Editor |

## Decision Making

### Non-Breaking Changes

Non-breaking changes follow a **lazy consensus** model:

- Proposed via pull request
- Approved after 72 hours with no objections from maintainers
- Any maintainer may merge after the waiting period

### Breaking Changes

Breaking changes to the specification require **explicit vote**:

- Labeled with `breaking-change`
- Requires approval from majority of active maintainers
- Minimum 7-day discussion period
- Changes affecting SPEC.md are coordinated with DIF TAAWG

## Relationship to DIF TAAWG

This repository implements the KYA-OS specification, donated to the **Decentralized Identity Foundation (DIF) Trusted AI Agents Working Group (TAAWG)** and ratified there as a DIF standard.

- **Spec decisions** are made in the working group
- **Implementation decisions** are made here
- This repo tracks the authoritative spec as it evolves in TAAWG
- Spec divergences should be reported as issues and resolved with the working group

### Incubation-to-Upstream Workflow & Cadence Separation

To keep the normative standard legible and predictable without slowing down reference-implementation hardening:

1. **Incubation & Working-Group Shaping:** New protocol capabilities and integration experiments incubate across staging/working-group repositories and prototypes. Once DIF TAAWG discussions converge on the wire semantics, changes are ported upstream here as batched, reviewable pull requests.
2. **Independent Multi-Oracle Verification Gate:** Every normative protocol change ported upstream must ship with deterministic conformance vectors (`conformance/vectors/`), updated dual hash pins (`coreVectorSetHash` / `fullVectorSetHash` in `conformance/SUITE-MANIFEST.json`), and passing verification across independent oracles (`conformance/verify.py` pure-Python stdlib verifier, C2SP `x509-limbo`, and OpenSSL differential checks where applicable).
3. **Slow Spec Cadence vs. Fast SDK Cadence:** `SPEC.md 1.0.0` is frozen as an immutable baseline (strict security errata only). New optional capabilities land as modular profiles (`SPEC-ENTITY-CARD.md`, `did:webvh`, workload identity, auditability) with **one rolled-up row per merged PR** in [SPEC-CHANGES.md](./SPEC-CHANGES.md), while `@kya-os/mcp` runtime hardening ships continuously on semver releases with non-normative behavior documented in [REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md).
4. **Repository Ownership & Multi-Org Stewardship:** Path-level review ownership is structured in [`.github/CODEOWNERS`](./.github/CODEOWNERS) to separate specification/conformance editors from TypeScript SDK maintainers as additional non-affiliated DIF TAAWG co-maintainers join the project.

## Becoming a Maintainer

To become a maintainer:

1. **Sustained contributions** — Demonstrate ongoing commitment through quality PRs, issue triage, and community engagement
2. **DCO compliance** — All contributions must be signed off per the Developer Certificate of Origin
3. **Nomination** — Nominated by an existing maintainer
4. **Approval** — Approved by majority vote of existing maintainers

## Code of Conduct

All participants are expected to follow professional conduct standards. Harassment, discrimination, and disruptive behavior are not tolerated.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
