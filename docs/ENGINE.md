# MeshVPN Data-Plane Engine (`meshbox`)

> Authoritative decisions: [ADR-0023](adr/0023-client-engine-embedded.md) (embedded client engine), [ADR-0029](adr/0029-meshbox-engine.md) (unified `meshbox` engine for client and server). Related specs: [CLIENT.md](CLIENT.md), [ARCHITECTURE.md](ARCHITECTURE.md), [engine/README.md](../engine/README.md).

---

## 1. Overview and Role

`meshbox` (`engine/`, Go module `meshvpn.local/engine`) is MeshVPN's unified data-plane engine built on a pinned `sing-box-lx` base with reproducible patches in `engine/patches/`. Both the native client (`meshvpn`) and server daemon (`meshd`) embed `meshbox` as an in-process Go library, eliminating multi-engine duplication and process-restart config reloads (ADR-0029).

`meshbox` exposes three interfaces:
1. **Go API:** embedded in `client/` (implementing C10 `Dataplane`) and `meshd` (implementing C8 `ServerEngine`).
2. **Local control API:** runtime inspection and management on a host.
3. **Standalone `meshbox` binary:** CLI/harness for debugging, conformance tests, and censorship lab stands.

**Module dependency invariant:** `engine/` never imports `core/*`; `core/` never imports `engine/`; `client/`, `meshd`, and `lab/` compose both.

---

## 2. Requirements

| Area | Capabilities |
|---|---|
| **Client ↔ Entry protocols** | VLESS (Reality, Vision, XHTTP `stream-up`/`packet-up`/`stream-one`), Shadowsocks-2022, Trojan, Hysteria2, TUIC, AnyTLS, ShadowTLS, `naive`, WireGuard, AmneziaWG 2.0/3.0, MASQUE, SSH, DNS tunnel (emergency) |
| **Inter-node & mesh** | WireGuard/AmneziaWG, VLESS, Hysteria2, reverse tunnels (`home` behind NAT) |
| **Routing & DNS** | Domain/IP/process rules, `fakeip`, geo-split rule sets, per-connection `mesh` outbound, route labels |
| **In-process control** | Atomic `ServerEngine.Apply(DesiredNode)` (online user/slot updates keyed by `uid_N:d` without dropping unaffected sessions), `KillSessions` (≤ 2s revocation), `Sessions()` (no client IP storage) |
| **Observability** | Per-connection `ConnectionTracker` (bytes, timing, close), outer socket `TCP_INFO` via custom dialer |
| **Platforms & modularity** | Linux (`glibc`/`musl`), Windows, Android (`libbox`/AAR), OpenWrt routers; compile-time build tags |

---

## 3. Architecture of `sing-box` Base and Extensions

- **Lifecycle (`Box`):** 4-phase startup (`Initialize → Start → PostStart → Started`) with `context`-scoped services and zero global singletons.
- **Adapters:** `Inbound`, `Outbound` (`N.Dialer`), `Endpoint` (combined inbound+outbound used for WireGuard/AmneziaWG), and `Service`.
- **Router:** `RouteConnectionEx / RoutePacketConnectionEx` supports `sniff`, `resolve`, `route`, `reject`, `hijack-dns`, and `bypass` (Linux kernel bypass for router fast paths); `Router.AppendTracker(ConnectionTracker)` provides non-invasive connection telemetry.
- **Compile-time registry:** `include/registry.go` wires protocol packages guarded by build tags (`with_quic`, `with_utls`, `with_wireguard`, `with_xhttp`, `with_awg`, `with_gvisor`, `with_naive_outbound`, `with_tailscale`, `with_lx_chain`), with `_stub.go` fallbacks returning clear "rebuild with tag" errors when disabled.
- **Android (`libbox`):** `experimental/libbox` provides `gomobile` bindings (`PlatformInterface` for `OpenTun()`, `FindConnectionOwner()`, network monitors) for Kotlin UI integration.

---

## 4. Build Profiles

Build tags in `Makefile` and `engine/meshbox/feature_*.go` control compiled capabilities per target:

| Profile | Build Tags | Target |
|---|---|---|
| `client` | `with_utls,with_quic,with_xhttp` | Native client (`meshvpn`): Reality/uTLS, Hysteria2/QUIC, XHTTP |
| `server` | `with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor` | Node daemon (`meshd`): VLESS+Reality, XHTTP, Hysteria2, AmneziaWG/WireGuard |
| `awg` | `with_wireguard,with_awg,with_gvisor` | Minimal WireGuard / AmneziaWG profile (inter-node links, constrained routers) |
| `full` | `with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor,with_lx_chain` | Complete feature set for testing and multi-hop builds |

Runtime configuration enables or disables compiled protocols dynamically via bundles and `Tactics` without shipping new binaries.

---

## 5. Server Data Plane (`ServerEngine` / C8)

`meshd` embeds `meshbox` in `server` profile, replacing external per-protocol daemons on MeshVPN nodes (ADR-0029):
- **Required server transports:** VLESS + Reality + Vision, VLESS + XHTTP (`stream-up` / `packet-up`), Hysteria2, and AmneziaWG.
- **Online user & slot management:** inbounds index credentials by `<uid_N hex>:<d decimal>` so `Apply(DesiredNode)` updates active credential windows (`installed_set`, CONTROL_PLANE §5.1a) atomically in-process without restarting the listener or dropping healthy users.
- **Session revocation:** removing a slot calls `KillSessions`, closing active TCP, QUIC/Hysteria2, and AWG peer state within ≤ 2s. `Sessions()` reports `(uid_N:d, inbound_tag, remote_addr_family)` without recording client IP addresses.

---

## 6. Client Integration and Xray Bridge

- **Embedded `mesh` outbound (`client/engine`):** implements C10 `Dataplane`, queries `core/path` (`Decider.Route`) synchronously per connection, manages child hop lifecycles via `registry.CreateOutbound`, and attaches a custom dialer to read outer-socket `TCP_INFO` (CLIENT.md §3.3–§3.4).
- **Xray conformance & exotic bridge (`mb_xray_bridge`):** Xray-core serves as the external conformance reference (VLESS/Reality/XHTTP compatibility) and an optional future bridge (`core.Dial`) for newly introduced Xray transports (e.g., VLESS Encryption / ML-KEM, Finalmask) before native porting into `meshbox`.

---

## 7. Router Fast Path (OpenWrt)

To sustain ~500+ Mbps VPN throughput and 1 Gbps LAN offload on router hardware (e.g., MT7981/MT7986, ADR-0008):

```
LAN ──► nftables (fw4 sets populated via DNS/IP)
          ├── direct        ──► hardware/software flow offload (~1 Gbps)
          ├── bulk tunnel   ──► kernel AmneziaWG module (~500+ Mbps)
          └── hard classes  ──► meshbox (TPROXY / auto_redirect: XHTTP / Reality)
```

Direct and bulk-AWG traffic bypasses userspace Go `TUN`, keeping `meshbox` memory bounded (`GOMEMLIMIT`) for DPI-evading classes only. Constrained `≤128 MB` MIPS routers (`router-min`) omit Go entirely and run kernel AWG + `nftables`.

---

## 8. Vendored Base, Patches, and Conformance

- `engine/third_party/fetch.sh` clones the pinned `sing-box-lx` commit (plus submodules) and `sing-quic` into git-ignored `engine/third_party/`, applying reproducible patches from `engine/patches/*.patch`.
- **Conformance matrix (`make test-engine`, `make test-client`):** verifies `meshbox` client and server interoperability against pinned upstream `xray` (VLESS-Reality-Vision, XHTTP modes) and `sing-box` (Hysteria2), AmneziaWG userspace ↔ kernel compatibility, and ≤ 2s slot revocation.

---

## 9. Licensing

`engine/` (`meshbox`, derived from `sing-box` / `sing-box-lx`) is **GPL-3.0-or-later**. Consequently, binaries linking `engine/` in-process—`meshvpn` (`client/`) and `meshd`—are also **GPL-3.0-or-later**. `core/` and `spec/` remain independent modules without importing `engine/` (ADR-0012, ADR-0029).
