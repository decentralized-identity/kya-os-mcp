# KYA-OS reference implementation notes

Status: non-normative.
Applies to: `@kya-os/mcp`, the TypeScript reference implementation of the KYA-OS MCP binding, from the release after 1.27.0.

This document describes how `@kya-os/mcp` behaves where the specifications leave a choice to the implementation: the order it runs its checks in, which code it reports when one input breaks more than one rule, the limits and defaults it applies, and the options it offers.
It changes with the package, not with the specifications.

The specifications are normative and always take precedence: [SPEC.md](./SPEC.md), [SPEC-ENTITY-CARD.md](./SPEC-ENTITY-CARD.md), [SPEC-MCP-EXTENSION.md](./SPEC-MCP-EXTENSION.md) and [SPEC-AUDIT-READ.md](./SPEC-AUDIT-READ.md).
Where this document and a specification differ, the specification governs, and the difference is a bug in the library, to be fixed in the library.
Nothing here is required of another implementation: one that behaves otherwise conforms wherever the specifications allow it.

The normative conformance suite, `conformance/vectors/`, checks only what the specifications require.
The reference suite, `conformance/reference/`, checks the behaviour this document describes, so that the library is held to it from release to release.
