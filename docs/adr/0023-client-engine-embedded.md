# ADR-0023: Embedded Client Engine (`meshbox`)

**Status:** accepted · 2026-12-12 (updated by [ADR-0029](0029-meshbox-engine.md)) · Supersedes [ADR-0006](0006-client-engine.md) · Spec: [CLIENT.md](../CLIENT.md) §3

## Context

Per-connection path selection and rapid failure recovery require sitting directly on every connection path and closing failed connections immediately. External Clash/gRPC APIs in `sing-box` 1.14 cannot select paths per connection or drive child hops, upstream `sing-box` lacks XHTTP/AWG and breaks Reality against recent Xray, and `sing-box` licensing bars "sing-box" from derivative names.

## Decision

1. **Embedded engine:** Build `meshbox` on `sing-box-lx` (pinned initially at `v1.14.9-lx.54`, verified across Reality-Vision, XHTTP `stream-up`/`packet-up`, and Hysteria2) and embed it in-process inside `meshvpn` (no separate engine daemon).
2. **Independent `engine/` module:** Per [ADR-0029](0029-meshbox-engine.md), `meshbox` lives in the top-level `engine/` module serving both `client/` and `server/`, with upstream updates ported manually and engine patches allowed inside `engine/`.
3. **Extension hooks & contract C10:** Register the `mesh` outbound via `include.OutboundRegistry()` / `box.Context` (building hops in `Start` with a dedicated `OutboundManager` for child-hop `detour`), collect per-connection telemetry via `Router.AppendTracker`, sample `TCP_INFO` in the custom dialer, and implement `core/path` `Dataplane` (`SetPaths`, `Probe`, `ClosePath`, `CloseConn`, `Snapshot`, `Events`; `Migrate` returns `ErrUnsupported` until post-MVP exit sessions).
4. **Build & conformance:** Client build tags `with_utls,with_quic,with_xhttp`; verified against pinned Xray (`v26.11.9`) across Reality-Vision, XHTTP, and UDP transports. Structure retains single-`gomobile`-AAR compatibility for Android.
5. **Naming & license:** Named `meshbox` (no "sing-box"); client ships under `GPL-3.0-or-later` ([ADR-0012](0012-license.md), [ADR-0029](0029-meshbox-engine.md)).

## Consequences

Process crashes restart cleanly under systemd with zero traffic leaks via the kernel `nftables` kill switch ([CLIENT.md](../CLIENT.md) §11); avoids external API constraints and 3-minute `urltest` blind spots.
