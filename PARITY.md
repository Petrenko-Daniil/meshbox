# Xray-core feature parity matrix

Generated for issue #1 ("Requirement: feature parity with Xray-core v26.11.9"), step 1 of
the acceptance criteria. This is **the matrix only** — no parity feature is implemented in
this PR. Status and especially every `n/a` reason are proposals for the project lead to
review and prioritise before any implementation work starts (see issue #1).

- Pinned Xray-core version: `v26.11.9` (`tools/fetch-xray.sh`), read from a throwaway
  clone of `https://github.com/XTLS/Xray-core` at tag `v26.11.9` (commit `676eaf66`).
  Source directories enumerated: `infra/conf`, `proxy/`, `transport/`, `app/`.
- meshbox is a sing-box fork (`third_party/sing-box-lx`, pinned `v1.14.9-lx.54`, plus
  `third_party/sing-quic`, `third_party/sing-vmess`, and meshbox's own glue in `meshbox/`).
  "Location" below points at the sing-box-lx / sing-quic / sing-vmess package unless noted.
- Conformance tests: today only two `TestXray*` functions exist, both in `meshbox/`:
  `TestXrayVLESSReality` (`meshbox/xray_test.go`) and `TestXrayXHTTP`
  (`meshbox/xray_xhttp_test.go`), run via `make test-xray`. Everything else below is
  "no conformance test yet".
- Status legend: **implemented** (meshbox has an equivalent, wire-compatible feature),
  **partial** (present but incomplete, limited, or via a shimmed/different path),
  **missing** (no equivalent today), **n/a?** (best-guess candidate for "deliberately not
  ported because of MeshVPN's own architecture" — not decided; needs the project lead's
  confirmation per the issue).

## Group 1 — censorship-resistance features (priority)

| Feature | Status | Location | Conformance test | Notes |
|---|---|---|---|---|
| REALITY (server/inbound) | implemented | `third_party/sing-box-lx/common/tls/reality_server.go`, `option/tls.go` (`InboundRealityOptions`) | `TestXrayVLESSReality` | |
| REALITY (client/outbound) | implemented | `third_party/sing-box-lx/common/tls/reality_client.go`, `option/tls.go` (`OutboundRealityOptions`) | `TestXrayVLESSReality` | |
| XTLS Vision flow (`xtls-rprx-vision`) | implemented | `third_party/sing-box-lx/protocol/vless/encryption/lx_vision.go` | no conformance test yet | Not covered by `TestXrayVLESSReality`, which only exercises REALITY; Vision itself is untested against real Xray. |
| VLESS post-quantum Encryption (ML-KEM / X25519, new in this Xray line) | partial | `third_party/sing-box-lx/protocol/vless/lx_encryption.go`, `protocol/vless/encryption/{client,server,common,xor}.go`; ML-KEM primitives via `third_party/sing-box-lx/submodules/utls/mlkem` | no conformance test yet | Present in the fork base; unclear if wired through meshbox's own config surface/build tags — needs a dedicated conformance test either way. |
| XHTTP transport — core (H1/H2/H3 modes) | implemented | `third_party/sing-box-lx/transport/v2rayxhttp/{http1,http2,http3}.go`; meshbox glue in `meshbox/feature_xhttp.go` (build tag `with_xhttp`) | `TestXrayXHTTP` | Gated behind the `with_xhttp` build tag — check `make test-profiles` covers a profile with it on. |
| XHTTP — `xmux` (stream multiplexing/tuning) | implemented | `third_party/sing-box-lx/transport/v2rayxhttp/xmux.go`, `option/v2ray_xhttp_xmux_range.go` | not covered by `TestXrayXHTTP` (grep needed) | |
| XHTTP — `xpadding` | implemented | `third_party/sing-box-lx/transport/v2rayxhttp/xpadding.go` | no conformance test yet | |
| XHTTP — reality-detect / sniff-guard on the XHTTP path | implemented | `third_party/sing-box-lx/transport/v2rayxhttp/reality_detect.go`, `sniff_guard_lx.go` | has its own `_test.go` (unit, not against pinned Xray) | meshbox-specific hardening beyond upstream Xray's XHTTP; worth keeping, but it's not something Xray itself has, so "parity" here is meshbox ahead, not behind. |
| XUDP (UDP-over-TCP/stream multiplexed UDP for VLESS/VMess) | implemented | `third_party/sing-vmess/xudp.go`, `protocol/vless/outbound.go`, `protocol/vmess/outbound.go` | no conformance test yet | |
| VLESS/Trojan fallbacks (multi-service on one port, by ALPN/path/SNI) | missing? | — | — | No `Fallback`-shaped option found in `third_party/sing-box-lx/option/vless.go` or `trojan.go`; sing-box historically relies on its own routing + multiplexed inbounds instead of Xray's inline per-protocol fallback table. Needs the project lead's call on whether routing-based approach is an accepted substitute (candidate n/a) or a real gap (candidate missing). |
| Fragment (TLS ClientHello / record fragmentation to evade DPI) | partial / n/a? | `third_party/sing-box-lx/option/lx_detour.go` (`LXDetourStripTLSFragment`, `TLSFragment`), `option/lx_sniff_guard.go` | no conformance test yet | Different architecture: meshbox's "detour strip" / sniff-guard layer does ClientHello fragmentation as part of a broader anti-fingerprint pipeline, not as Xray's standalone `fragment` stream-setting. Functionally overlapping but not wire-identical; needs the project lead to decide if this counts as parity or needs its own Xray-compatible knob. |
| Noises (Xray's configurable packet padding/noise generator, mainly for mKCP/UDP paths) | missing | — | — | No `Noises`/packet-noise equivalent found in `third_party/sing-box-lx` outside of utls fingerprint randomization (a different concern). Candidate for real gap, not n/a — DPI-evasion-relevant per the issue's own priority list. |
| finalmask family as a whole (Xray's new `transport/internet/finalmask`: fragment/noise/header/mkcp/realm/salamander/sudoku/udphop/xdns/xicmp/xmc submodules) | missing (mostly) | — | — | This is a large new Xray v26.11.9 subsystem; only the fragment-like piece has a rough meshbox analogue (above). The rest (salamander/sudoku obfuscation, udp hop, xdns/xicmp cover channels, xmc) appear to have no meshbox counterpart at all. Likely the single biggest real gap uncovered by this matrix — needs explicit prioritisation, not a blanket n/a. |

## Group 2 — the rest

### Protocols

| Feature | Status | Location | Conformance test | Notes |
|---|---|---|---|---|
| VLESS (inbound+outbound) | implemented | `third_party/sing-box-lx/protocol/vless/` | `TestXrayVLESSReality` | |
| VMess (inbound+outbound, AEAD) | implemented | `third_party/sing-box-lx/protocol/vmess/`, `third_party/sing-vmess/` | no conformance test yet | |
| Trojan | implemented | `third_party/sing-box-lx/protocol/trojan` (dir present) | no conformance test yet | |
| Shadowsocks (legacy, single-user) | implemented | `option/shadowsocks.go`, `protocol/shadowsocks` | no conformance test yet | |
| Shadowsocks-2022 (AEAD, blake3 multi-user) | implemented | `option/shadowsocks.go` (2022 ciphers), `test/shadowsocks_test.go` | unit test only, not against pinned Xray | |
| ShadowsocksR | implemented | `option/shadowsocksr.go` | no conformance test yet | Xray dropped SSR; meshbox (via sing-box-lx) keeps it for legacy clients — ahead of Xray here, not a gap. |
| HTTP proxy (in/out) | implemented | sing-box-lx standard inbound/outbound set (not Xray-specific) | n/a (not an Xray conformance concern) | |
| SOCKS (in/out) | implemented | sing-box-lx standard inbound/outbound set | n/a | |
| Dokodemo-door (Xray's transparent/forward inbound) | n/a? | — | — | meshbox's `tun`/`redir`/`tproxy` inbounds likely cover this via a different config shape; needs confirmation this is intentional, not an oversight. |
| Freedom outbound (Xray's direct-send-with-knobs outbound) | n/a? | `third_party/sing-box-lx/option/direct.go` ("direct" outbound) | — | Functionally similar; naming/knobs differ, needs the project lead to confirm equivalence. |
| Loopback / DNS outbound (Xray's internal proxy chaining) | n/a? | — | — | meshbox uses sing-box's own outbound chaining (`detour`) and `protocol/chain`; plausible substitute, not confirmed. |
| Hysteria (v1) | implemented | `protocol/hysteria`, `third_party/sing-quic/hysteria` | no conformance test yet | |
| Hysteria2 | implemented | `protocol/hysteria2`, `third_party/sing-quic/hysteria2` | `meshbox/hysteria2_test.go` (meshbox-internal, not against pinned Xray) | |
| MASQUE / CONNECT-IP | implemented | `protocol/masque`, `transport/masque` | no conformance test yet | |
| TUIC | implemented | `third_party/sing-quic/tuic` | no conformance test yet | Not an Xray feature upstream (Xray has no TUIC); listed for completeness since it appears in meshbox. |
| WireGuard / AmneziaWG | implemented | `transport/wireguard`, `option/wireguard_awg.go` | `meshbox/awg_test.go` (meshbox-internal) | Xray v26.11.9 has WireGuard outbound; no AmneziaWG. meshbox is ahead here. |

### Transports

| Feature | Status | Location | Conformance test | Notes |
|---|---|---|---|---|
| TCP / raw | implemented | sing-box-lx base | n/a | |
| mKCP | missing | — | — | Confirmed absent: no `kcp`-named package anywhere under `third_party/sing-box-lx` (sing-box itself dropped KCP transport upstream). Real gap vs. Xray's `transport/internet/kcp`, not an oversight in this pass. |
| WebSocket | implemented | `transport/v2raywebsocket` | no conformance test yet | |
| HTTP/2 ("h2") | implemented | part of `transport/v2rayxhttp/http2.go` path | no conformance test yet | |
| HTTPUpgrade | implemented | `transport/v2rayhttpupgrade` | no conformance test yet | |
| gRPC (gun) | implemented | `transport/v2raygrpc`, `transport/v2raygrpclite` | no conformance test yet | |
| QUIC transport | implemented | `transport/v2rayquic` | no conformance test yet | |
| XHTTP (splithttp) | implemented | see Group 1 | `TestXrayXHTTP` | |

### Management / API

| Feature | Status | Location | Conformance test | Notes |
|---|---|---|---|---|
| Xray `app/commander` + `app/observatory/command` (gRPC management API, stats/health query) | n/a (best guess) | `meshbox/server.go` (meshbox's own node-daemon integration surface, ADR-0029) | n/a | meshbox deliberately replaces Xray's gRPC management API with its own `meshbox/server.go` surface, per the project's module-boundary decision. Flagged n/a per the issue's own example; still needs explicit project-lead sign-off before being folded into an ADR. |
| `app/stats` (traffic counters API) | partial | likely covered by sing-box's own stats/experimental clash-api equivalent | no conformance test yet | Needs confirmation the data meshbox exposes is equivalent, not just present. |

### Routing / rules (`app/router`)

| Feature | Status | Location | Conformance test | Notes |
|---|---|---|---|---|
| Domain / IP / port / process / network rule conditions | implemented | `third_party/sing-box-lx/option/rule.go` (`DefaultRule`: domain, domain_suffix, domain_keyword, domain_regex, geosite, geoip, ip_cidr, port, port_range, process_name, process_path, network, protocol sniff, …) | no conformance test yet | Richer field set than Xray's router in several respects (process/package/network-type/WiFi SSID matching). |
| Logical (AND/OR) rule composition | implemented | `option/rule.go` (`LogicalRule`) | no conformance test yet | |
| Balancing strategies (random, least-load, least-ping) | implemented | `option/group.go`, `option/urltest_tolerance_lx.go` (urltest-based selection) | no conformance test yet | sing-box's outbound-group model (`urltest`, `selector`, etc.) rather than Xray's `balancer` block; functionally overlapping, worth a project-lead confirmation that it counts as parity. |
| Lua scripting in routing (`app/router/lua.go`, `script.go`) | missing | — | — | No Lua/script rule type found in meshbox's own rule option set. Real gap or deliberate (attack surface) exclusion — needs a decision, not an assumption. |
| Observatory / health-check probing | implemented | `option/urltest_tolerance_lx.go`, sing-box `urltest` outbound | no conformance test yet | |

### DNS (`app/dns`)

| Feature | Status | Location | Conformance test | Notes |
|---|---|---|---|---|
| UDP / TCP / local / DoH / DoQ nameservers | implemented | `third_party/sing-box-lx/option/dns.go` (sing-box's own DNS server type set) | no conformance test yet | |
| Hosts override | implemented | `option/dns.go` (`Hosts`), `option/dns_record.go` | no conformance test yet | |
| FakeDNS / FakeIP | implemented (migrated) | `option/dns.go` — legacy fakeip removed in favour of sing-box's newer per-server fakeip format (see in-file migration note) | no conformance test yet | Config shape differs from Xray's `fakedns` app; behavior equivalence not verified. |
| DNS Lua scripting (`app/dns/lua.go`, `script.go`) | missing | — | — | Same note as router Lua scripting above. |
| DNS result caching | implemented | `third_party/sing-box-lx/dns` (cache_controller equivalent in sing-box core) | no conformance test yet | |

### Misc Xray app-level features

| Feature | Status | Location | Conformance test | Notes |
|---|---|---|---|---|
| `app/reverse` (Xray's reverse-proxy tunnel bridging) | n/a? | `protocol/bridge`, `option/bridge.go` | — | meshbox/sing-box-lx has its own `bridge` concept; plausible substitute, needs confirmation. |
| `app/metrics` | n/a? | sing-box's own experimental/clash-api metrics | — | |
| `app/geodata` (geoip/geosite providers) | implemented | referenced via `option/rule.go` (`geosite`, `geoip` fields, `schema:"omit"` — pluggable provider) | no conformance test yet | |
| `app/log` | n/a | sing-box's own `log` package | n/a | Pure infra, not a wire-format / censorship-resistance concern. |
| `app/policy` (per-user/level timeouts & buffer policy) | missing? | — | — | No obvious equivalent found in this pass; low priority but worth a line item so it isn't silently dropped. |

## Open follow-ups for the project lead

1. Confirm or reject every `n/a?` row above (management API replacement, fallbacks via
   routing, freedom/dokodemo/loopback/reverse/metrics equivalents, Lua scripting exclusion).
2. Decide priority order within Group 1, especially: Noises / finalmask subsystem (flagged
   missing and DPI-relevant), fallbacks (flagged uncertain), and getting Vision/XUDP/VLESS
   Encryption under `make test-xray` (flagged as implemented but untested against the
   pinned Xray binary).
3. This matrix was built by directory/grep enumeration of a throwaway Xray v26.11.9 clone
   and meshbox's own tree in one pass; a few rows are explicitly flagged "needs a
   follow-up grep" (mKCP location) or "uncertain" — treat those as todo items for whoever
   picks up the prioritised work, not as settled facts.
