# ADR-0029: Unified `meshbox` Engine for Client and Server

**Status:** accepted · 2026-12-15 · Supersedes [ADR-0005](0005-server-data-plane.md) and [ADR-0015](0015-xray-session-revocation.md) · Updates [ADR-0004](0004-secrets-and-credentials.md), [ADR-0012](0012-license.md), [ADR-0013](0013-repository-topology.md), [ADR-0023](0023-client-engine-embedded.md) · Contract: C8 (`core/node`), [ARCHITECTURE.md](../ARCHITECTURE.md) §3–5

## Context

Running Xray + AWG + `hysteria` on servers alongside `sing-box-lx` on clients duplicated protocol maintenance, and external Xray could not terminate live sessions on multiplexed (XHTTP/mux) or UDP (Hysteria2) transports via gRPC API without out-of-band log correlation and `netlink SOCK_DESTROY`.

## Decision

1. **Top-level `engine/` module (`meshbox`):** Extract `meshbox` into `engine/` (`meshvpn.local/engine`, future repository `meshbox`), maintained as a custom engine derived from `sing-box-lx` where upstream patches are ported manually and internal API divergence/patches are permitted.
2. **Unified engine:** Both `meshvpn` (`client/`) and `meshd` (`server/`) embed `meshbox`, replacing Xray and standalone `hysteria` on nodes.
3. **Interfaces & build tags:** Expose a Go library API, local management API, and standalone `meshbox` binary; support build profiles `full`, `client`, `server`, and `awg` (minimal inter-node/router AWG profile).
4. **Mandatory server transports:** VLESS + Reality + Vision, VLESS + XHTTP (`stream-up`/`packet-up` over TCP/H2 + Reality, verified via bidirectional conformance against Xray and `meshvpn`), Hysteria2, and AmneziaWG.
5. **In-process `meshd` integration (contract C8 `core/node`):**
   - `Apply(ctx, DesiredNode)` is idempotent and in-process (no config file rewrites or restarts). User and credential changes are atomic. Listener, `Overlay` and `Outbounds` changes bind new listeners first and keep listeners whose tag, network, address and port are unchanged (with their sessions); on failure the previous state is restored, and a failed rollback returns an error wrapping `ErrApplyPartial`. Swapping ports between inbounds cannot be atomic.
   - Inbound users/slots are keyed by `uid_N:d`; a slot carries a set of credentials (`User.Creds`) so grace windows can be expressed.
   - Only sessions of a credential that leaves the set are terminated, within **≤ 2 s** (TCP, QUIC/Hysteria2, AWG peer); removing a slot terminates all sessions of its key, removing an inbound all of its sessions.
   - `KillSessions(ctx, userKey)` and `Sessions(ctx)` (`uid_N:d`, inbound tag, remote address family; **no IP storage**).
   - The entry→exit hop is part of the contract: `DesiredNode.Overlay` (AWG interface, node peers, routes) and `Outbounds` (`direct` or `overlay` via a peer). Listen ports are unique per `(tcp|udp, address, port)`.
6. **Acyclic module graph:** `engine/` never imports `core/*`; `core/` never imports `engine/`; `client/` and `server/` import both.
7. **Licensing & authority placement:** `engine/`, `meshvpn` (`client/`), and `meshd` (`server/`) are `GPL-3.0-or-later`; `core/` remains independently licensable ([ADR-0012](0012-license.md)). Authority count (`N ≥ 1`) and placement (including co-location on public entry nodes, surfaced as a `meshctl doctor` warning per [ADR-0004](0004-secrets-and-credentials.md)) are operator-configurable.

## Consequences

Removes external Xray, access-log scraping, and `netlink SOCK_DESTROY` (`core/drivers/xray` retired); project maintains server-side XHTTP and cross-engine conformance tests inside `engine/`.
