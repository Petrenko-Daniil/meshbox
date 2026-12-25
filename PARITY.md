# meshbox parity matrix and prioritised work plan

Issue #1 · 2026-12-25 · Proposed order for project lead review

**First priority is keeping connections usable under Russian TSPU filtering.** Start with
tests that distinguish a blocked path from a broken client. A successful handshake alone
does not establish that the tunnel carries data or that a revoked session closes.

- **Lab evidence supplied for 2026-12-25.** Native TLS fragmentation succeeded in 0/5
  trials against a local DPI emulator that reassembled multiple TLS records. The
  `common/tlsfragment` split-at-zero bug and +41 ms Nagle delay are being fixed separately.
  Retest after those fixes. These are not measurements of TSPU.
- **Working assumptions from desk research.** SNI, protocol and packet sizes can be
  classifiers, including WireGuard handshake sizes. Reports from February 2026 of
  REALITY signatures on port 443 are unverified. No proposed countermeasure has a
  measured field success rate here.

## How to read the matrix

**Target** is Xray-core `v26.11.9` (`tools/fetch-xray.sh`, `meshbox/xray_test.go`).
**X** below is the older local reference `github.com/xtls/xray-core@v1.260327.0`
(March 2026, MPL-2.0). All Xray code findings refer to **X**, including removals and
absences. The November pin still needs comparison. **Pin?** marks differences or claims
from the previous inventory that X cannot substantiate. No Xray code is imported.

**Paths.** Xray paths use `C/` for `infra/conf/` and `T/` for `transport/internet/`.
`C/xray.go` selects proxies, `C/transport_internet.go` selects streams, TLS, socket options
and masks, and `main/distro/all/all.go` loads apps. Meshbox paths without a repository
prefix are under `third_party/sing-box-lx/` (`v1.14.9-lx.54` plus `patches/`).
`V/` and `Q/` mean `third_party/sing-vmess/` and `third_party/sing-quic/`.

| Profiles | Makefile tags and reachability |
|---|---|
| All | `awg`, `client`, `server`, `full` all include `with_wireguard,with_awg,with_gvisor` and untagged registrations. |
| Standard | `client`, `server`, `full` add `with_utls,with_quic,with_xhttp`. The first two have identical tags. |
| Full only | `full` also enables `with_lx_chain`. |

Offline Linux/amd64 `go list -deps` and `go build ./meshbox` succeeded for all three tag
sets. No runtime tests were run in this audit. `make test-profiles` covers client, server
and awg, skipping `TestVision*`. `make test` and `make test-xray` default to full.

- **Implemented** means the named capability has a built constructor and a reachable
  configuration or API path. **Partial** gives the exact limit. **Missing** means no
  matching path. **Off** means excluded, unregistered or rejected. **N/A?** requires
  lead approval to accept a substitute or exclude a feature.
- Unless marked otherwise, access is **all profiles via raw JSON**. `meshbox/box.go`
  builds the `include/registry.go` registries for `Options.RawConfig` and
  `ServerConfig.RawConfig`. `Server.UpsertInbound` accepts `RawInboundSpec` for inbounds
  and endpoints. `ApplyRouting` takes raw outbounds and rules. Typed specs are in
  `meshbox/server_spec.go`. Registration alone gives no online user management.
- **Tests** name existing coverage. No result is implied. **R** = `TestXrayVLESSReality`
  (plain and Vision), **SNI** = `TestXrayVLESSRealityMultipleServerNames` (Xray client),
  **H** = `TestXrayXHTTP`. R and H exercise both directions on Linux, including session
  kill on meshbox. **Local** means meshbox tests only, **vendor** means vendored tests.
  A dash means no dedicated meshbox or pinned test identified.

## Xray parity

### TLS, VLESS and multiplexing

| Capability and X evidence | Meshbox status and path | Tests |
|---|---|---|
| REALITY client and server, `T/reality` | **Implemented**, standard. `common/tls/reality_{client,server}.go`, client requires uTLS. `VLESSRealityInbound` accepts multiple names via patch 0600. | R, SNI, H, local `vless_test.go` |
| REALITY options, `C/transport_internet.go` | **Partial**. `option/tls.go` exposes short IDs and client version, lacks X's ML-DSA-65 seed/verify options. **Pin?** Check version defaults at the pin. | SNI covers allowed and rejected names only |
| uTLS, `T/tls/tls.go` fingerprint maps | **Partial**, standard. `common/tls/utls_client.go` supports Chrome, `chrome_155`, Firefox, Edge, Safari, iOS, Android, QQ, 360, random and randomized. Legacy Chrome PSK/PQ names select Chrome Auto. X's versioned Hello catalog differs. | R/H use Chrome, vendor preset tests |
| ECH, `T/tls/config.go`, `C/transport_internet.go` | **Implemented** for Go TLS, both directions. `common/tls/ech.go` uses client config or DNS lookup and server keys. No extra tag. uTLS client in standard. Both REALITY ends reject ECH. X's query and socket controls differ. | — |
| VLESS, `C/vless.go`, `proxy/vless` | **Implemented**, both directions. `protocol/vless`, `option/vless.go`. Typed REALITY in standard. | R, H, local `vless_test.go` |
| XTLS Vision, `proxy/vless/{inbound,outbound}` | **Implemented**. User and outbound `flow` reach `V/vless/{client,service,vision}.go`. Standard adds `vision_utls.go` for REALITY. Patch `sing-vmess-0001` guards concurrent filtering. | R, local `TestVisionVLESSRealityIntegration` |
| VLESS Encryption, X client encryption and server decryption in `proxy/vless` | **Partial**. Raw outbound `encryption` reaches `protocol/vless/{outbound,lx_encryption}.go` and `protocol/vless/encryption/client.go` (ML-KEM/X25519, 0/1-RTT). No inbound decryption option or server implementation. `lx_vision.go` adapts Vision. | Vendor parser, handshake guard and Vision adapter tests |
| XUDP, `common/xudp`, `proxy/{vless,vmess}/outbound` | **Partial**. VLESS defaults to XUDP when `packet_encoding` is omitted. VMess opts in via `xudp` on `ListenPacket`, while UDP `DialContext` uses ordinary packets. `V/xudp.go` writes frames. Both services dispatch CommandMux to `V/mux.go`, which discards extra metadata including X's global ID. | — |
| Mux.Cool, `common/mux`, `C/xray.go`, `app/proxyman/outbound` | **Partial**. VLESS and VMess accept inbound CommandMux. `option/multiplex.go` and `common/mux` use sing-mux (h2mux, smux, yamux). No equivalent outbound Mux.Cool selector, XUDP concurrency or UDP/443 policy. | — |
| VLESS fallback, `C/vless.go` | **Missing**. X selects by name, ALPN and path with decryption off. `option/vless.go` has no such table. REALITY handshake forwarding and post-auth routing serve different purposes. | — |
| Trojan fallback, `C/trojan.go` | **Partial**. `protocol/trojan/inbound.go` handles `fallback` and TLS `fallback_for_alpn`, without X's name/path or PROXY version selection. | — |

### XHTTP (SplitHTTP)

X uses `C/transport_internet.go` and `T/splithttp/{dialer,hub,mux,xpadding}.go`.
Meshbox uses **standard** profiles, `include/v2rayxhttp.go`, `option/v2ray_xhttp.go` and
`transport/v2rayxhttp/` below. Use raw `transport` or `VLESSRealityInbound.Transport`
with `V2RayTransportSpec.Raw`. **Set an explicit mode for a meshbox REALITY server.**

| X capability | Meshbox status and path | Tests |
|---|---|---|
| H1/H2, `stream-up` and `packet-up` | **Implemented** both ways. `client.go`, `conn.go`, `server.go`, `server_session.go` (patch 0100). TCP server accepts HTTP/1.1 and prior-knowledge H2. REALITY selects H2. Client `stream-up` propagates `CloseWrite` (patch 0820); `packet-up` cannot express upload EOF on the wire and closes. | H over REALITY, abrupt close, kill, `xray_xhttp_modes_test.go`, `halfclose_test.go`. Vendor reorder, limits and expiry tests |
| `stream-one` and `auto` | **Implemented** (patches 0900, 0910). The server accepts the same modes per setting as the pinned Xray; client `stream-one` implements `CloseWrite` (patch 0820). Client auto selects stream-one for REALITY, packet-up otherwise. | `TestXrayXHTTPModes` |
| H3 | **Partial**. TLS client with sole ALPN `h3` reaches `http3.go` via `http_version.go`. Server is TCP only and refuses packet serving. | Vendor `http3_test.go`, `packetup_http3_test.go` |
| `xmux` | **Implemented** client pool (patch 1000). `xmux.go` controls concurrency, connection count, reuse, request count, lifetime and keepalive, and closes retired HTTP/2 sockets promptly after stream drain. Independent of Mux.Cool. | H uses defaults, `TestXrayXHTTPXmuxRotation`, vendor `xmux*_test.go` |
| X-Padding | **Implemented**. `xpadding.go`, `meta.go`, `server.go` generate and check legacy Referer or configurable cookie/header/query/query-in-header padding, repeat-x or tokenish. | H sets client `x_padding_bytes` to `100-1000`. Vendor `TestXPaddingObfsPlacements` |
| Session, sequence and upload placement | **Implemented**. `meta.go` and `server.go` handle path/query/header/cookie metadata and packet-up body/header/cookie/auto data. | Vendor `xhttp_test.go`, `TestServerUplinkPlacements` |
| `downloadSettings` | **Missing**. X permits a separate downlink except in stream-one. `client.go` uses the same transport for both legs. | — |
| REALITY detection and sniff guard | **Implemented** fork hooks. `reality_detect.go` drives auto selection. `sniff_guard_lx.go` propagates handshake state from `lx.sniff_guard`. X checks REALITY directly. | Vendor tests for both hooks |

### Fragmentation, masks and UDP

| Capability and X evidence | Meshbox status and path | Tests |
|---|---|---|
| Freedom TCP `fragment`, `C/freedom.go`, `proxy/freedom` | **Partial**. `option/tls.go` has `fragment`, `record_fragment` and fallback delay. `common/tlsfragment` wraps Go TLS, uTLS and REALITY. `route/conn.go` also applies route-level splits. No X packet-range, length, interval and split-count policy. | Vendor tests, lab result above |
| TCP desynchronisation | **Partial**. `common/tlsspoof` is already wired via TLS `spoof` and route `tls_spoof` on supported platforms. Requires raw socket support. REALITY client rejects TLS spoof options. No reassembly-resistance claim. | Vendor only |
| Freedom UDP `noises`, `proxy/freedom/freedom.go` | **Missing**. X writes configurable extra datagrams. `protocol/direct` has no generator. AWG junk is protocol-specific. | — |
| Ordered finalmask chains, `T/finalmask`, TCP/UDP loaders in `C/transport_internet.go` | **Missing** general chain in `option/v2ray_transport.go` and `transport/v2ray`. No pluggable TCP fragment, UDP noise, custom or preset headers, TCP/UDP Sudoku, UDP xdns or xicmp. Resolver DNS and routed ICMP are unrelated. | — |
| mKCP transport, `T/kcp` | **Missing** from transport options and registry. X separately loads UDP `mkcp-original` and `mkcp-aes128gcm` masks. Neither is present here. | — |
| UDP Salamander, `T/finalmask/salamander` | **Partial**, standard. Hysteria2 only, both ways via `obfs.type`, typed `Hysteria2Inbound.ObfsType`, `protocol/hysteria2` and `Q/hysteria2`. Gecko also exists. | No dedicated meshbox obfs case |
| QUIC tuning, X `finalmask.quicParams` | **Partial**, standard. `option/http.go` and `protocol/hysteria2/{inbound,outbound}.go` expose receive windows, keepalive, path MTU discovery and BBR profiles. No shared X-style block across carriers. | — |
| Port hopping, X `finalmask.quicParams.udpHop` in `T/{hysteria,splithttp}/dialer.go` | **Partial**, standard. Hysteria v1/v2 clients use `server_ports` and `hop_interval`, v2 adds `hop_interval_max`. `Q/hysteria/client.go` and `Q/hysteria2/client.go` call `NewHopConn`. No XHTTP H3 hopping or automatic server port mapping. | — |
| **Pin?** Separate finalmask `realm`, `udphop`, `xmc` | Absent as mask loaders in X. **Partial** related functionality only. Standard builds register Hysteria2 Realm clients, inbounds and service (`include/quic.go`, `Q/hysteria2/realm`). No generic xmc implementation identified. | — |

### Other protocols and transports

For proxy rows see X's `C/xray.go`, named `C/*.go` builders and `proxy/` handlers.
Meshbox registrations are in `include/{registry,quic,wireguard}.go`. For streams compare
X's `T/` packages and transport parser with `transport/v2ray/registry.go`.

| X capability | Meshbox status and path | Tests |
|---|---|---|
| VMess AEAD, Trojan | **Implemented**, both ways via `protocol/vmess`, `V/` and `protocol/trojan`. Fallback and mux limits above. | — |
| Shadowsocks classic AEAD and 2022 | **Implemented**, both ways. `protocol/shadowsocks/{inbound,inbound_multi,outbound}.go` includes 2022 multi-user. No claim for every legacy cipher. | Vendor `test/shadowsocks_test.go` |
| ShadowsocksR absent in X | **Off**. Both registrations are removal errors in `include/registry.go`. | — |
| HTTP and SOCKS proxies | **Implemented**, both ways via `protocol/{http,socks}`, plus `mixed` inbound. | Local SOCKS helper and routing tests only |
| Dokodemo-door, TUN | **Partial**. `protocol/direct` inbound overrides destination. `protocol/redirect` and `protocol/tun` support interception. X's `portMap` and `followRedirect` differ. **N/A?** | — |
| Freedom and Blackhole | **Partial**. `protocol/direct`, route overrides and `protocol/block` cover sending and blocking. See fragment, noises and socket gaps. **N/A?** for remaining configuration differences. | Local routing tests for direct |
| Loopback, `C/loopback.go` | **Missing** inbound-tag reinjection. Outbound `detour` and full-only `protocol/chain` compose hops. **N/A?** | — |
| DNS outbound, `C/dns_proxy.go` | **Partial**. `protocol/dns/outbound.go` exists but is unregistered. `route/route.go` supports `hijack-dns`. **N/A?** | — |
| Hysteria2, `C/hysteria.go`, `T/hysteria` | **Implemented** as standard `hysteria2` in/out, typed inbound, `protocol/hysteria2`, `Q/hysteria2`. No generic Hysteria stream carrier for other proxies. | Local `hysteria2_test.go` TCP, UDP, rotation and teardown |
| Hysteria v1, TUIC, MASQUE absent in X (X requires Hysteria v2) | **Implemented** in standard. `protocol/{hysteria,tuic}` both ways, `protocol/masque` CONNECT-IP outbound only. | — |
| WireGuard, `C/wireguard.go` and both X proxy loaders. AWG absent in X. **Pin?** Earlier inventory listed outbound only. | **Implemented** as endpoint. The old outbound is a removal stub. `protocol/wireguard`, `transport/wireguard`, `AWGInbound`. Advanced ranges, S3/S4 and I1–I5 are exposed but unverified against independent peers. | Local `awg_test.go` basic J/S1/S2, fixed H1–H4, live peers and kill |
| TCP/raw, WebSocket, HTTPUpgrade | **Implemented** both ways. Empty transport selects TCP. `transport/v2raywebsocket` and `transport/v2rayhttpupgrade` register both ends. | R for raw only |
| gRPC (gun), `T/grpc` | **Partial**. `transport/v2ray/grpc_lite.go` selects `v2raygrpclite` both ways. Full `v2raygrpc` requires absent `with_grpc`. X multiMode unverified. | — |
| Standalone HTTP/H2 and QUIC | X rejects legacy `http/h2/h3` and `quic` in the transport parser. **Implemented** separately here via `transport/v2rayhttp` and standard-only `transport/v2rayquic`. XHTTP above covers modern H2/H3. | — |

### Socket options, routing, DNS and operations

| Capability and X evidence | Meshbox status and path | Tests |
|---|---|---|
| `sockopt`, X `SocketConfig`, `T/sockopt_linux.go` | **Partial**. `option/{inbound,outbound}.go`, `common/{dialer,listener}` wire marks, interface binding, TFO, MPTCP and keepalive. No equivalent general TCP congestion, window clamp, MSS, user timeout, v6-only or custom sockopt controls. Listener rejects legacy PROXY options. | — |
| Dialer selection, `T/dialer.go` | **Partial**. `detour`, domain resolver, network strategy and fallback delay overlap dialer proxy and Happy Eyeballs. No matching SRV/TXT address-port policy or full X racing controls. Transparent proxying uses separate inbounds. | — |
| Rule conditions and logic, `C/router.go`, `app/router` | **Implemented** domain/IP/port/network/process matching in `route/rule/rule_default.go`, subject to OS process visibility. Also nested AND/OR rules. X combines fields with AND (`app/router/condition.go`). | Local `routing*_test.go` covers live routing, not every matcher |
| Balancing and observatory, `C/router.go`, `app/observatory` | **Partial**. `protocol/group` has selector, URL tests, fastest, failover and rotating pools with stickiness. No matching X random/least-load policies or observatory RPC. | Vendor group tests |
| Geodata, `C/router.go` loads GeoIP/GeoSite data | **Partial**. `route/rule/rule_default.go` rejects legacy database fields. Use rule sets. **Pin?** No separate `app/geodata` in X. **N/A?** for native data format. | — |
| Resolvers, `app/dns/nameserver.go` | **Implemented** UDP, TCP, local, DoH via `dns/transport`, plus DoT. DoQ and HTTP/3 DNS require standard. X offers local-mode DoQ. | — |
| Hosts, FakeDNS, cache, `app/dns/{dns.go,fakedns,nameserver_cached.go}` | **Implemented** via registered `dns/transport/{hosts,fakeip}` servers and `dns/client.go` cache. Different persistence and configuration surfaces. | — |
| **Pin?** Router and DNS Lua | No Lua/script handlers in X's `app/router` or `app/dns`. **Missing** from meshbox route and DNS rule builders. **N/A?** pending pin review and scripting decision. | — |
| Reverse, `app/reverse`, `C/reverse.go`, `C/vless.go` | **Missing** bridge/portal and per-user VLESS reverse. `protocol/bridge` attaches a network interface. It cannot provide a reverse tunnel. | — |
| Commander and health RPC, `C/api.go`, `app/commander`, `app/observatory/command` | **Partial**. ADR-0029 uses in-process `meshbox/server.go`. Vendored `service/api` uses its own daemon RPC. **N/A?** for Xray RPC compatibility. | Local server, drain and routing tests |
| Stats and metrics, `app/stats`, `app/metrics` | **Partial**. `meshbox/sessions.go` exposes active sessions and remote family without client IPs. No per-user byte counters on Server or X expvar endpoint. Clash and V2Ray API stubs cannot supply them. **N/A?** for X export format. | Local `sessions_test.go` |
| Logging, `app/log` | **Implemented** native `log/` via raw config. **N/A?** for X format and log RPC. | — |
| Level policy, `C/policy.go`, `app/policy` | **Missing** per-level handshake, idle, directional timeout and buffer policy. Listener and TLS timeouts are per configuration. **N/A?** | — |

## Upstream sing-box capabilities outside our profiles

This compares the vendored tree with our Makefile, including lx extensions. None of
these optional tags is set, even in full. See the matching `include/*.go` and stub files.

| Disabled capability | VPN use and boundary |
|---|---|
| Naive outbound, `with_naive_outbound` | Alternative HTTPS client requires Cronet. Naive TCP inbound is already registered, with HTTP/3 in standard. |
| Tailscale, `with_tailscale` | Endpoint, DNS, certificate provider and DERP relay for mesh connectivity. WireGuard alone does not enable them. |
| OpenVPN, OpenConnect, `with_openvpn`, `with_openconnect` | Endpoint and DNS interoperability with existing private networks. |
| TrustTunnel, `with_trusttunnel`, and Cloudflared, `with_cloudflared` | Alternative tunnel in/out and reverse ingress respectively. Neither supplies Xray reverse. |
| ACME, `with_acme`, and DHCP DNS, `with_dhcp` | Certificate renewal and network-provided resolvers. Static TLS and local DNS work independently. |
| Clash API, V2Ray API, `with_clash_api`, `with_v2ray_api` | Optional external control and stats integrations. Rule hit counters also require absent `with_lx_command`. |
| Full gRPC transport, `with_grpc` | Evaluate only if the lite transport fails a required interop case. |
| lx impairment simulator, `with_lx_impair` | `protocol/impair` can model delay, loss and rate limits for recovery tests. P0 uses local fixtures without this tag. |
| Android `experimental/libbox` | No AAR target in this Makefile. `Options.PlatformInterface` already accepts platform hooks. |

## Beyond both

- Distinguish SNI failures, UDP loss and post-handshake freezes with paired local probes.
  Use the result to select an approved transport and SNI for the next dial, with cooldown.
- Require a TCP desynchronisation candidate to deliver intact data against a reassembling
  emulator before recommending it. Keep a plain TLS control and record added latency.
- Preserve healthy sessions while changing paths. Today `Server` rotates VLESS/Hysteria2
  credentials, updates AWG peers, drains outbounds and replaces rules (patches 0001–0400).
  Prove isolation during failover. Same-tag `UpsertInbound` currently removes before create.

## Prioritised backlog

Filtering benefits below are hypotheses. S = focused test or
adapter, M = several paths, L = new subsystem or lifecycle change. **Lead** marks a
decision before implementation. Flag Server API changes, new wire formats and new dependencies
for lead review. Every **N/A?** above also needs a separate lead ruling.
Compare each **Pin?** with the pinned source before accepting or excluding that row.

Write the listed test first. For shared protocols use pinned Xray in both directions
(`make test-xray`) and meshbox ↔ meshbox on owned loopback fixtures. For one-sided
features record rejection on the missing side until implemented. For fork-only features
use local pairs and an independent peer where available. Require race runs and fuzz new
wire parsers. Keep vendor edits in `patches/` with a README. Client selection policy
belongs in the embedding client under ADR-0023, outside this module.

### P0 — start now with existing interfaces and formats

| # | Feature and reason | Where | First conformance test | Size and risk |
|---|---|---|---|---|
| 1 | Reassembly regression test. The lab saw 0/5 successes. — **covered** (`TestTLSFragmentReassemblyRegression`, 2026-12-25) | `common/tlsfragment`, `meshbox/helpers_test.go`, ADR-0002 lab | Replay the same ClientHello unsplit and split against single-record and reassembling readers. Assert intact peer bytes, record SNI visibility and delay before/after the separate fix. | M · emulator bias and timer noise |
| 2 | Block detection fixture. A successful dial can still freeze. — **covered** (`TestBlockDetectionLoopbackFixture`, 2026-12-25) | `meshbox/local_handler_test.go`, patch 0500 | Pair a healthy echo with SNI rejection, stalled first byte and UDP loss. Require distinct observations and an inconclusive result if both controls fail. | M · outage misclassification |
| 3 | REALITY SNI failover test. One allowed name may be filtered. — **covered** (`TestRealitySNIFailover`, 2026-12-25) | `meshbox/xray_test.go`, `vless_test.go`, patch 0600 | Block the first allowed name in the fixture, redial the second, reject an unlisted name and keep an existing stream alive. | S · shared destination may also be blocked |
| 4 | XHTTP mode compatibility. REALITY auto can select a refused mode. — **covered** (`TestXrayXHTTPModes`, 2026-12-25) | `meshbox/xray_xhttp_modes_test.go`, patches 0100, 0820 | Add local pairs for both explicit modes on H1/H2, verify REALITY auto refusal, and check Xray half-close behavior. | M · stream-up half-close fixed on meshbox; packet-up/Xray close cleanly |
| 5 | X-Padding coverage. Request shape may identify a tunnel. — **covered** (`TestXrayXPadding`, 2026-12-25) | `transport/v2rayxhttp/{xpadding,server}.go`, `meshbox/xray_xhttp_test.go` | Round-trip both methods at each placement, reject out-of-range lengths and compare first-request sizes. | M · random lengths and intermediary rewriting |
| 6 | uTLS preset compatibility. ClientHello shape may matter even with a working SNI. — **covered** (`TestXrayUTLSFingerprints`, 2026-12-25) | `common/tls/utls_client.go`, `meshbox/xray_test.go` | Capture local handshakes for common presets, verify ALPN and transfer, check aliases and invalid names. | S · preset drift |
| 7 | VLESS XUDP interop. UDP may need a TCP path. — **covered** (`TestXrayVLESSXUDP`, 2026-12-25) | `protocol/vless/outbound.go`, `V/{xudp,mux}.go`, `meshbox/xray_test.go` | Force XUDP with and without Vision, echo to two destinations, reconnect and check flow isolation and UDP/443 policy. | M · silent native UDP fallback |
| 8 | Hysteria2 Salamander interop. A UDP alternative may survive selective filtering. — **covered** (`TestXrayHysteria2Salamander`, 2026-12-25) | `Q/hysteria2`, `meshbox/hysteria2_test.go` | Compare plain and obfuscated TCP/UDP echo with Xray's UDP mask, reject mismatched settings and check session kill. | M · incompatible framing or blanket UDP loss |

Findings from the covering tests (2026-12-25, pinned Xray, loopback):

- `edge`, `qq`, `ios`, `360` and `android` uTLS presets cannot complete REALITY, for an
  Xray client as well as for meshbox. Do not offer them for REALITY.
- A client half-close previously lost the reply over XHTTP and over VLESS + REALITY on
  TCP in both Xray and meshbox. Meshbox now preserves half-close replies in
  `meshbox <-> meshbox` over VLESS + REALITY/TCP (plain and `xtls-rprx-vision`, via
  `sing-box-lx-0800`, `sing-box-lx-0810`, `sing-vmess-0002`, and `WatchClose` in
  `meshbox/sessions.go`) and over XHTTP `stream-up` (plus client `stream-one`
  `CloseWrite`, via `sing-box-lx-0820`), with bounded half-close inactivity lifetimes and
  session kill/removal teardown verified by `TestHalfClose*` and `TestXrayXHTTPModes`.
  XHTTP `packet-up` has no upload-EOF signal in its per-packet POST wire format and still
  closes on `CloseWrite`; pinned Xray (`v26.11.9`) continues to drop half-close replies in
  both directions across VLESS+REALITY/TCP and all XHTTP modes.

### P1 — recovery and transport diversity

| # | Feature and reason | Where | First conformance test | Size, risk and decision |
|---|---|---|---|---|
| 9 | Automatic transport selection. Recover from a frozen path. | Client assembler via `meshbox/box.go` RegisterOutbounds | Use #2 to stall REALITY. Verify the next dial uses approved XHTTP, cooldown prevents oscillation and no direct traffic escapes. | M · retry storms. **Lead** fallback policy |
| 10 | Automatic SNI selection. Recover from name-specific failure. | Client assembler, `meshbox/server_spec.go` ServerNames | Automate #3, expire a failed choice and stop when all approved names fail. | M · stale allowlist. **Lead** name policy |
| 11 | TCP desynchronisation under reassembly. Record splitting failed locally. | `common/tlsspoof`, `common/tls`, #1 lab | Compare existing spoof support with plain TLS under reassembly. Require authenticated transfer, measure failures and reject unsupported sockets. | L · privileges and OS variance. **Lead** platform scope and any new packet behaviour |
| 12 | ECH interoperability. Hide the inner SNI on ordinary TLS. | `common/tls/ech.go`, `dns/transport` | Test static and DNS-discovered configs, inspect outer name, exercise expired config and reject REALITY combinations. | M · resolver failure or clear-SNI retry |
| 13 | XHTTP connection rotation. Long reuse patterns may be distinctive. — **covered** (`TestXrayXHTTPXmuxRotation`, 2026-12-26) | `transport/v2rayxhttp/{xmux,http2}.go`, `meshbox/xray_xmux_test.go`, patch 1000 | Force request, reuse, age, connection-count and concurrency limits during parallel transfers (`hMaxRequestTimes`, `hMaxReusableSecs`, `cMaxReuseTimes`, `maxConnections`/`maxConcurrency`), count TCP accepts on a loopback proxy, drain open streams, close old connections and verify goroutine/FD baseline against meshbox and pinned Xray. | S · timing flakes |
| 14 | XHTTP stream-one server. Accept REALITY auto clients. — **done** (2026-12-26) | Patch 0100, `transport/v2rayxhttp/server.go` | Turn #4's refusal into a duplex streaming case with bounded buffers, cancellation and user kill. | L · stalled bodies. **Lead** extend accepted wire modes |
| 15 | Hysteria2 port hopping. A port-specific block may spare other ports. | `protocol/hysteria2/outbound.go`, `Q/hysteria` | Relay two local UDP ports to one listener. Drop one port and verify transfer after a hop. | M · NAT expiry and deployment mapping |
| 16 | AWG ranged headers. Fixed handshake patterns may be identifiable. | `meshbox/awg_test.go`, `option/wireguard_awg.go` | Exercise nonconstant H1–H4 ranges against an AWG peer, check range membership, reconnect and remove a peer. | M · peer version skew. **Lead** before any wire extension |
| 17 | Credential revocation during failover. Retired paths must respect access changes. | `meshbox/{server,sessions}.go`, `drain_test.go` | Drain under XHTTP load, revoke one credential, require closure within 2 s and uninterrupted sibling traffic. | M · stale sessions and cross-user closure |
| 18 | VLESS Encryption inbound. Complete an alternative VLESS path with unknown filtering value. | `protocol/vless`, `option/vless.go` | First validate existing outbound against the pin. Then test inbound 0/1-RTT, Vision, mismatched credentials and fallback conflicts. | L · handshake state. **Lead** wire scope, dependencies and any typed API change |

### P2 — conditional gaps and product integration

| # | Feature and reason | Where | First conformance test | Size, risk and decision |
|---|---|---|---|---|
| 19 | XHTTP separate download. Asymmetric filtering may affect only one leg. | `option/v2ray_xhttp.go`, `transport/v2rayxhttp/client.go` | Use distinct local legs, verify routing and cleanup on downlink loss, reject stream-one combinations. | L · path leakage. **Lead** configuration and wire scope |
| 20 | XHTTP H3 server. Additional path where UDP works. | Patch 0100, `transport/v2rayxhttp` | Negotiate H3 with TLS, echo both upload modes and close a stalled QUIC session. | L · resource limits. **Lead** new server wire mode |
| 21 | VLESS fallback dispatch. Unrecognised clients may expose a listener. | `protocol/vless/inbound.go`, `option/vless.go` | Route unauthenticated name/ALPN/path cases to isolated sinks. Verify authenticated traffic never reaches them. | L · open forwarding. **Lead** policy and API scope |
| 22 | UDP noises. Test whether initial packet shape matters. | `protocol/direct`, X `C/freedom.go` reference | Compare local datagram counts, bounds and ordering with Xray. Confirm application payload integrity. | M · extra traffic. **Lead** packet policy |
| 23 | General finalmask chain. Reuse masks outside Hysteria2 only if justified. | New transport wrapper beside `transport/v2ray` | Compare ordered and reversed mask fixtures with the pin. Reject invalid combinations. | L · wire drift. **Lead** format and one decision per mask |
| 24 | mKCP. Alternative for lossy paths where UDP remains usable. | New package via `transport/v2ray/registry.go` | Test loss, reordering and bounded teardown against pinned mKCP before adding masks. | L · congestion and maintenance. **Lead** wire format and dependency |
| 25 | Naive outbound. Test a different HTTPS stack. | `include/naive_outbound.go`, Makefile | Add isolated profile, check local Naive peer transfer and disabled-profile refusal. | L · native packaging. **Lead** Cronet dependency and profile |
| 26 | Reverse tunnel. Reach private services behind NAT, with indirect TSPU value. | New registry package, `meshbox/box.go` | Verify a permitted service after reconnect and deny an unlisted destination. | L · unintended exposure. **Lead** X bridge/portal versus VLESS reverse |
| 27 | Online byte counters. Distinguish idle sessions from stalled transfers. | `meshbox/{sessions,server}.go` | Compare known TCP/UDP byte totals through a drain, check cleanup and absence of client addresses. | M · overhead and privacy. **Lead** Server API under ADR-0029 |

## Top eight

Start with **1** reassembly regression, **2** block detection and **3** SNI failover.
Check **4** XHTTP modes, **5** X-Padding and **6** uTLS presets against the pin.
Verify **7** VLESS XUDP for UDP over TCP and **8** Hysteria2 Salamander for a separate UDP path.
