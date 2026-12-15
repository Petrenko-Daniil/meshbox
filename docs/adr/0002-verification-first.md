# ADR-0002: Verification-First Architecture

**Status:** accepted · 2026-12-11

## Context

Distributed control-plane invariants (state convergence, monotonic revocation) and real-world censorship resistance (DPI connection freezes, SNI blocks) cannot be verified reliably with isolated unit tests alone. Automated, machine-checkable verification must catch regressions before code reaches users or field environments.

## Decision

Build five verification layers into the architecture from the start:

1. **Specification as data (`spec/vectors/`):** Canonical test vectors (CBOR encoding, hashes, signatures, state transitions, credential derivation, subscription formats) authored before implementation and enforced across all language implementations.
2. **Invariant property tests:** Explicit specification invariants (e.g., arbitrary delivery order produces identical state digests, revoked entities never return, nodes never learn `user_id`) verified with property-based generators (`pgregory.net/rapid`).
3. **Deterministic simulation:** Control-plane packages depend only on injected `Clock`, `Network`, `Storage`, and `Rand` interfaces, enabling seeded virtual-time simulations of packet loss, reordering, delays, network partitions, and clock drift.
4. **Censorship emulation lab:** Container/`netns` + `nftables` testbed reproducing DPI drops after N packets (TCP/UDP freeze), SNI blocks, IP/CIDR blocks, UDP blackholes, throttling, and whitelists across a transport × scenario matrix in CI.
5. **Compatibility matrix:** Automated and release checks across third-party clients (v2rayN, Hiddify, v2rayNG, Happ, Throne, AmneziaVPN), subscription formats, server versions, and target router hardware.

Supporting practices:
- **Contracts before code:** Component boundaries ([ARCHITECTURE.md](../ARCHITECTURE.md) §3) define schemas and test vectors before implementation.
- **Small packages with narrow interfaces:** Keep core packages self-contained and testable in isolation.
- **Day-one observability:** `meshctl explain`, cross-node digest comparison, and desired-vs-observed state reporting.
- **Field validation:** Real-network measurements under active censorship remain necessary to validate lab models.

## Consequences

Early engineering effort focuses heavily on testbeds, vectors, and simulation before user-facing features. This investment enables shipping the full CRDT control plane (ADR-0003) safely from v1.
