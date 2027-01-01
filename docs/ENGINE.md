# MeshVPN Data-Plane Engine (`meshbox`)

> Authoritative decisions: [ADR-0023](adr/0023-client-engine-embedded.md) (embedded client engine), [ADR-0029](adr/0029-meshbox-engine.md) (unified `meshbox` engine for client and server). Related specs live in the umbrella repository (`docs/CLIENT.md`, `docs/ARCHITECTURE.md`, `docs/CONTROL_PLANE.md`).

---

## 1. Overview and Role

`meshbox` (`engine/`, Go module `meshvpn.local/engine`) is MeshVPN's unified data-plane engine built on a pinned `sing-box-lx` (`v1.14.9-lx.54`) and `sing-quic` base with reproducible patches in `engine/patches/`. Both the native client (`meshvpn`) and server daemon (`meshd`) embed `meshbox` as an in-process Go library (ADR-0029).

Interfaces:
1. **Go API (`meshbox` package):** implemented on `dev` — `Box`, `Server`, `ParseOutbound`, and `CompiledFeatures`.
2. **Local control API:** *planned* (not present in `engine/` on `dev`).
3. **Standalone `meshbox` binary:** *planned* (no `cmd/` in `engine/` on `dev`).

**Format boundary:** `meshbox` accepts JSON-encoded `sing-box` configuration via `Options.RawConfig` (and optionally `ServerConfig.RawConfig`, `RoutingUpdate.{Outbounds,Rules}`, `RawInboundSpec.Raw`, `V2RayTransportSpec.Raw`, and `ParseOutbound`), decoded with `sing`'s `sjson.UnmarshalExtendedContext`. Sealed CBOR `NetworkBundle` payloads are **not** parsed inside `engine/`: they are verified, opened, and projected outside in `client/` and `server/` via `core/bundle`.

**Module dependency invariant:** `engine/` never imports `core/*`; `core/` never imports `engine/`; `client/`, `server/`, and `lab/` compose both (ADR-0029).

---

## 2. Capabilities (Current `dev` vs Planned)

| Area | Status on `dev` |
|---|---|
| **VLESS + Reality + Vision** | Implemented and tested (`vless_test.go`, `xray_test.go`; requires `with_utls`, Xray tests `linux && with_utls`) |
| **VLESS + XHTTP** | Server patches (`sing-box-lx-0100-xhttp-server.patch`, `sing-box-lx-0900-xhttp-stream-one-server.patch`, `sing-box-lx-0910-xhttp-server-hardening.patch`, requires `with_xhttp`) support `stream-up`, `packet-up`, and `stream-one` (`mode: "auto"` with REALITY); **HTTP/3 is refused by the server**. Tested against pinned Xray in both directions (`xray_xhttp_test.go`, `xray_xhttp_modes_test.go`; requires `linux && with_utls && with_xhttp`) |
| **Hysteria2** | Implemented and tested (`hysteria2_test.go`; requires `with_quic`) |
| **Shadowsocks-2022, Trojan, AnyTLS, ShadowTLS, SSH (outbound)** | Registered unconditionally in `sing-box-lx` `include/registry.go`; no `meshbox` typed `InboundSpec` wrapper or integration tests yet |
| **TUIC, MASQUE (outbound)** | Registered under `with_quic` (`client`, `server`, `full` profiles); no `meshbox` typed wrapper or integration tests yet |
| **WireGuard / basic AmneziaWG** | Implemented and tested (`awg_test.go`; requires `with_wireguard,with_awg,with_gvisor`) with basic obfuscation (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, single-number `H1`–`H4`) |
| **AmneziaWG 2.0/3.0** | *Planned / unverified in `meshbox`:* `AWGOptions` carries the fields (`S3`/`S4`, ranged `H1`–`H4`, `I1`–`I5`, `HeaderProtectionKey`, `ContentPaddingAddition`, timing knobs, `RandomTrailers`, `DisableCookies`) and `sing-box-lx` accepts them under `with_awg`, but `meshbox` tests do not yet cover AWG 2.0/3.0 features or interoperability |
| **`naive`** | *Planned / disabled:* `with_naive_outbound` is not enabled in any build profile (`include/naive_outbound_stub.go` returns a `"rebuild with -tags with_naive_outbound"` error); `meshbox` has no `naive` spec or tests |
| **DNS tunnel (emergency), reverse tunnels (`home` behind NAT)** | *Planned* (not present in `engine/` or `include/registry.go`) |
| **Routing & DNS** | `sing-box` router and DNS transport registry (including `fakeip`) are wired in `Box`; per-connection `mesh` outbound is supplied outside `engine/` via `Options.RegisterOutbounds` |
| **In-process control (`meshbox.Server`)** | Implemented: `UpsertInbound`, `RemoveInbound`, `Inbounds`, `InboundPort`, `AddUser`/`RemoveUser`/`ReplaceUsers`/`Users`, `AddAWGPeer`/`RemoveAWGPeer`/`ReplaceAWGPeers`, `ApplyRouting`, `Sessions`, `KillSessions`. Higher-level `ServerEngine.Apply(DesiredNode)` lives in `server/` (`meshd`) |
| **Observability** | `sessionTracker` (`adapter.ConnectionTracker`) tracks active sessions without client IP storage (`ID`, `UserKey`, `Inbound`, `InboundType`, `Network`, `OpenedAt`). `remote_addr_family`, byte counters, and outer-socket `TCP_INFO` dialer are *planned* / outside `engine/` |
| **Platforms & modularity** | Compile-time build tags in `engine/Makefile` and `engine/meshbox/feature_*.go`. Android `libbox`/AAR packaging and OpenWrt fast path are *planned* / outside `engine/` |

---

## 3. Architecture of `sing-box` Base and Extensions

- **Lifecycle (`Box`):** `New(Options)` rejects empty `RawConfig`, builds the six registries (`Inbound`, `Outbound`, `Endpoint`, `DNSTransport`, `Service`, `CertificateProvider`), optionally calls `Options.RegisterOutbounds`, wraps a cancellable `context.Context` via `box.Context(...)`, unmarshals JSON via `sjson.UnmarshalExtendedContext[option.Options]`, and constructs `box.Box` without starting listeners. `Start()` calls `box.Box.Start()`; `Close()` closes the box and cancels its context.
- **Adapters:** `Inbound`, `Outbound`, `Endpoint` (used for WireGuard/AWG), `Service`, `DNSTransport`, and `CertificateProvider`.
- **Router & `sessionTracker`:** `NewServer` attaches `sessionTracker` (`adapter.ConnectionTracker`) via `Router().AppendTracker`. It hooks `RoutedConnection`, `RoutedPacketConnection`, and `RoutedFlow` keyed by `userKey` and outbound tag without storing client IPs; AWG sessions are attributed by longest-prefix match of source IP against configured peer `AllowedIPs`.
- **Compile-time registry & build tags:**
  - Profile tags wired in `engine/Makefile` and `engine/meshbox/feature_*.go`: `with_utls`, `with_quic`, `with_xhttp`, `with_wireguard`, `with_awg`, `with_gvisor`, `with_lx_chain` (reported at runtime by `meshbox.CompiledFeatures()`).
  - Additional upstream `sing-box-lx` tags in `third_party/sing-box-lx/include/` that are **not enabled** in any `meshbox` build profile: `with_naive_outbound`, `with_tailscale`, `with_clash_api`, `with_v2ray_api`, `with_acme`, `with_dhcp`, `with_cloudflared`, `with_trusttunnel`, `with_openconnect`, `with_openvpn`, `with_ccm`, `with_ocm`, `with_usbip`, `with_lx_impair`.
  - Disabled features fall back to explicit stub errors (for example, `naive` outbound returns `"rebuild with -tags with_naive_outbound"`, and AWG options without `with_awg` return `"awg support not built"` / `"rebuild with -tags with_awg"`).
- **Android (`libbox`):** *planned* — upstream `experimental/libbox` exists in `sing-box-lx` but is not built or wired by `engine/Makefile`.

---

## 4. Build Profiles

Build tags in `engine/Makefile` and `engine/meshbox/feature_*.go` control compiled capabilities per target:

| Profile | Build Tags (`engine/Makefile`) | Target |
|---|---|---|
| `client` | `with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor` | Native desktop client (`meshvpn`): Reality/uTLS, Hysteria2/QUIC, XHTTP, WireGuard/AWG (umbrella ADR-0035) |
| `server` | `with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor` | Node daemon (`meshd`): VLESS+Reality, XHTTP, Hysteria2, WireGuard/AWG |
| `awg` | `with_wireguard,with_awg,with_gvisor` | Minimal WireGuard / AmneziaWG profile (inter-node links, constrained routers) |
| `full` | `with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor,with_lx_chain` | Complete feature set for testing and multi-hop builds |

Note: `with_naive_outbound` is not included in any profile. Per umbrella ADR-0035, `client` matches the umbrella repository `Makefile` and includes `AWG_TAGS` (`with_wireguard,with_awg,with_gvisor`) for default desktop builds; mobile and router builds choose their tags separately. `meshbox.CompiledFeatures()` reports the seven profile flags compiled into the binary.

---

## 5. Server Data Plane (`meshbox.Server`)

`meshd` embeds `meshbox.Server` in the `server` profile. The higher-level C8 `ServerEngine.Apply(DesiredNode)` contract (ADR-0029) is implemented in `server/` on top of these primitives:

- **Inbounds and endpoints:** `UpsertInbound(InboundSpec)`, `RemoveInbound(tag)`, `Inbounds()`, `InboundPort(tag)`. Built-in typed specs are `VLESSRealityInbound`, `Hysteria2Inbound`, and `AWGInbound`. `RawInboundSpec` and `V2RayTransportSpec` pass raw `sing-box` JSON directly (used, for example, for XHTTP); `UpsertInbound` populates `listen_port`, `Users`, and WireGuard peer state from raw JSON too so subsequent `InboundPort`, `Users`, `AddUser`, and `RemoveUser` calls stay consistent. `RemoveInbound` (and replacement inside `UpsertInbound`) closes existing tracked sessions that entered via that inbound.
- **Online user management:** `AddUser`, `RemoveUser`, `ReplaceUsers`, and `Users` manage credentials keyed by `User.Key` (for example `<uid_N hex>:<d decimal>`) on `vless` and `hysteria2` inbounds without restarting the box. `ReplaceUsers` atomically replaces the full user list and rejects empty or duplicate keys and missing protocol credentials (`UUID` for VLESS, `Password` for Hysteria2). User removal updates credentials only; callers call `KillSessions(userKey)` to terminate existing sessions, while `sessionTracker` rejects in-flight handshakes for users already removed from managed `vless`/`hysteria2` inbounds.
- **Online AWG peer management:** `AddAWGPeer`, `RemoveAWGPeer`, and `ReplaceAWGPeers` manage peers on running `wireguard`/AWG endpoints (`PublicKey` and `AllowedIPs` required).
- **Live routing (`ApplyRouting`):** applies a `RoutingUpdate` (`Outbounds`, `Rules`, `Remove` — JSON objects and tags) without restarting the box:
  1. Validate all outbound tags, rules, and removals with no side effects first (rejecting removal of the default outbound or any outbound still referenced by kept/new rules or by a non-removed outbound).
  2. Create and start new outbounds (also rejecting any new outbound that depends on a tag in `Remove`); roll them back on any failure.
  3. Validate and atomically swap the route rule list via `Router.ReplaceRules`; roll back new outbounds on failure.
  4. Mark retired outbounds so in-flight routed connections cannot slip through, then close live sessions routed through outbounds listed in `Remove` (including sessions of unauthenticated inbounds).
  5. Remove the retired outbounds, retrying those still referenced by a group removed later in the same pass. An error here is returned after the new routing is already in effect.
- **Session inspection and revocation:** `Sessions()` returns `map[string][]SessionInfo` (`ID`, `UserKey`, `Inbound`, `InboundType`, `Network`, `OpenedAt` — **no client IP storage**; `remote_addr_family` is not currently recorded). `KillSessions(userKey)` closes tracked TCP/UDP/flow sessions and Hysteria2 QUIC sessions (tested ≤ 2 s).
- **XHTTP server:** `sing-box-lx-0100-xhttp-server.patch`, `sing-box-lx-0900-xhttp-stream-one-server.patch`, and `sing-box-lx-0910-xhttp-server-hardening.patch` serve `stream-up`, `packet-up`, and `stream-one` (`auto` with REALITY); HTTP/3 is refused.

---

## 6. Client Integration and Xray Bridge

- **Custom outbounds (`Options.RegisterOutbounds`):** allows assemblers (such as `client/engine`) to register custom outbound types before `Options.RawConfig` is parsed. `ParseOutbound(ctx, raw)` decodes a single outbound JSON object using the box's registries.
- **Xray conformance & bridge (`mb_xray_bridge`):** `TestXrayVLESSReality` (`xray_test.go`, plain and `xtls-rprx-vision`, plus session kill) and `TestXrayXHTTP` (`xray_xhttp_test.go`, `stream-up` and `packet-up` over Reality, plus abrupt close and session kill) test loopback interoperability in both directions against the pinned Xray binary (`v26.11.9`) fetched by `tools/fetch-xray.sh` (`make test-xray`). `mb_xray_bridge` itself is *planned* (not present in `engine/` on `dev`).

---

## 7. Router Fast Path (OpenWrt)

*Planned / outside `engine/`:* target architecture for MT7981/MT7986 routers offloads direct traffic and kernel AmneziaWG while steering only hard DPI-evasion classes through `meshbox` (`TPROXY` / `auto_redirect`).

---

## 8. Vendored Base, Patches, and Verification

- `engine/third_party/fetch.sh` clones pinned `sing-box-lx` (`v1.14.9-lx.54`, `dc30a97840f0d3cf0887334927ad42ae5f942d10`, plus verified submodules) and copies/downloads `sing-quic` (`v0.7.2-0.20261207120018-a512d1004402`) and `sing-vmess` (`v0.2.9-0.20261130040717-f97239c0f17e`) into git-ignored `engine/third_party/`, applying `engine/patches/*.patch`:
  - `sing-box-lx-0001-online-users-managers-awg-v2ray.patch` — online inbound/endpoint start & remove, `Scope.CloseChild`, string-keyed VLESS/Hysteria2 users, AWG peer management, `v2ray` server transport registry
  - `sing-box-lx-0100-xhttp-server.patch` — XHTTP server transport (`with_xhttp`, `stream-up`/`packet-up` only)
  - `sing-box-lx-0200-live-route-rules.patch` — `Router.ReplaceRules` atomic rule table swap
  - `sing-box-lx-0300-live-outbounds.patch` — `OutboundManager.StartOutbound` and `Remove`
  - `sing-box-lx-0400-manager-snapshots.patch` — lock-protected snapshots in `Inbounds()` and `Outbounds()`
  - `sing-box-lx-0800-reality-halfclose.patch` — REALITY client/server `CloseWrite` half-close propagation (close-notify without tearing down the read half)
  - `sing-box-lx-0810-route-halfclose-timeout.patch` — bounded half-close inactivity timeout and `WatchClose` session-teardown propagation in TCP relays
  - `sing-box-lx-0820-xhttp-halfclose.patch` — XHTTP `streamConn` (`stream-one`) and `splitConn` (`stream-up`) `CloseWrite` support
  - `sing-box-lx-0900-xhttp-stream-one-server.patch` — XHTTP `stream-one` and REALITY `auto` server support with Xray-conformant mode matrix, bounded buffers, and stalled-body timeout
  - `sing-box-lx-0910-xhttp-server-hardening.patch` — XHTTP server hardening: post-`ServeHTTP` `ResponseController` panic guard, pre-handshake session cap and 10s timeout, `IdleTimeout` and `stream-up` keepalive write deadlines, and Xray probing parity
  - `sing-box-lx-1000-xmux-http2-close.patch` — XHTTP XMUX HTTP/2 retired connection cleanup: retries `CloseIdleConnections()` and closes tracked `net.Conn`s after async HTTP/2 stream cancellation so rotated connections do not linger until the 300s idle timeout
  - `sing-box-lx-1100-xhttp-mux-handshake.patch` — XHTTP pre-handshake completion for long-lived mux/XUDP handlers (`serverConn.HandshakeSuccess` + first downstream write, and `common/mux/router.go` reporting handshake success)
  - `sing-box-lx-1200-xhttp-server-dos.patch` — XHTTP server DoS hardening: validate `seq`/meta and admit session before reading `packet-up` body, global upload buffer limit, per-source pre-handshake cap, and pending pushes counted in `maxBytes`
  - `sing-box-lx-1300-xmux-rotation-race.patch` — XHTTP XMUX rotation race fix: reserve `openUsage` under the pool mutex inside `acquireContext`/`getContext` (and `newDetachedClient`) before releasing `m.access`
  - `sing-box-lx-1400-httpupgrade-xray-compat.patch` — accept `Sec-WebSocket-Key` in the `v2rayhttpupgrade` server (still omitting `Sec-WebSocket-Accept`) for Xray v26.11.9 client interoperability
  - `sing-box-lx-1500-xhttp-packetup-dos.patch` — XHTTP `packet-up` DoS fix: incremental chunked body reads with read deadline and `session.done` cancellation, single-flight authenticated-only `claimGlobalBypass`, and pre-decode combined header+cookie metadata bounds
  - `sing-box-lx-1600-reality-handshake-and-fallback.patch` — `RealityServer` hardening: wait for first client byte before dialing `HandshakeServer`, enforce `HandshakeTimeout` across handshake phases, clear inherited/handshake deadlines on fallback entry, and add bidirectional fallback idle timeout (90 s) and fallback rate limits (after 2 MiB)
  - `sing-box-lx-0700-tlsfragment-split-inside-label.patch` — ClientHello fragmentation cuts strictly inside every SNI label before the public suffix
  - `sing-box-lx-0710-tlsfragment-keep-nodelay.patch` — keep `TCP_NODELAY` after the fragmented ClientHello
  - `sing-box-lx-0720-tlsfragment-sni-bounds.patch` — validate `server_name_list` and `host_name` lengths in `IndexTLSServerName` and slice `ServerName` to `sniLen` bytes
  - `sing-quic-0001-hysteria2-users-and-sessions.patch` — Hysteria2 string-keyed users and `CloseUser`
  - `sing-vmess-0002-vision-halfclose.patch` — `VisionConn.CloseWrite` propagation across padded and `directWrite` modes
  - `sing-vmess-0003-mux-handshake-success.patch` — report `N.ReportHandshakeSuccess` on authenticated VLESS/VMess `CommandMux` connections before blocking in `HandleMuxConnection`
  - `sing-vmess-0004-vision-checkptr.patch` — resolve `VisionConn` `input`/`rawInput` pointers via `reflect.Value.Addr().UnsafePointer()` instead of `uintptr`-to-`unsafe.Pointer` arithmetic so Vision passes `-race` with `checkptr` enabled
- **Existing tests (`engine/meshbox/`):** `box_test.go` (JSON config contract, `Box` lifecycle, `ParseOutbound`), `vless_test.go` (VLESS+Reality+Vision, concurrent user updates, `RawInboundSpec`), `hysteria2_test.go` (Hysteria2 QUIC/UDP kill, concurrent user updates), `awg_test.go` (basic AWG peer add/remove/replace and kill), `routing_test.go` (`ApplyRouting` live swap, rollback/leak, unauthenticated inbound session teardown), `halfclose_test.go` (half-close reply delivery, silence/hang bounded cleanup, `KillSessions`/`RemoveUser` teardown, Xray compat), `xray_test.go` (`TestXrayVLESSReality`, plain and Vision against Xray in both directions on Linux), `xray_xhttp_test.go` (`TestXrayXHTTP`, `stream-up` and `packet-up` against Xray in both directions on Linux), and `xray_xhttp_modes_test.go` (`TestXrayXHTTPModes`, mode matrix and XHTTP half-close behavior).
- **Commands:** inside `engine/`, `make check`, `make test` (runs all tests under `-race` with `checkptr` enabled), `make test-profiles`, and `make test-xray` (runs `TestXray*` with `-race` against the binary from `tools/fetch-xray.sh`). From the umbrella repository, `tools/agent-test engine ./meshbox/...` runs the package tests.

---

## 9. Licensing

`engine/` (`meshbox`, derived from `sing-box` / `sing-box-lx`) is **GPL-3.0-or-later**. Binaries linking `engine/` in-process — `meshvpn` (`client/`) and `meshd` (`server/`) — are also **GPL-3.0-or-later**. `core/` and `spec/` remain independent modules without importing `engine/` (ADR-0012, ADR-0029).
