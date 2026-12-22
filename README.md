# meshbox

`meshbox` is the data-plane engine of MeshVPN, a censorship-resistant federated VPN. It is
based on [`sing-box-lx`](https://github.com/Leadaxe/sing-box-lx) (a sing-box fork) and is used
both by the client (`meshvpn`) and by the node daemon (`meshd`), which embeds it as a Go library
and manages inbounds, users and sessions in-process.

Status: pre-alpha, under active development.

## Goals

- One engine for client and server: VLESS + REALITY + Vision, VLESS + XHTTP, Hysteria2,
  AmneziaWG/WireGuard, and more.
- Feature parity with Xray-core (pinned version in `tools/fetch-xray.sh`), verified by
  conformance tests against real Xray in both directions.
- Online management without restarts: users keyed by string, AWG peers, session teardown
  within 2 s, no client IP storage (`meshbox/server.go`).
- Maintainable divergence from upstream: changes to `sing-box-lx` are a reproducible patch
  series in `patches/`; new protocols and transports prefer new packages registered through
  sing-box registries over patches.

## Layout

| Path | Content |
|---|---|
| `meshbox/` | Go API: box lifecycle, server management API, build-profile feature switches |
| `patches/` | Patch series applied to the pinned `sing-box-lx` and `sing-quic` sources |
| `third_party/fetch.sh` | Fetches the pinned sources into `third_party/` (git-ignored) and applies `patches/` |
| `tools/fetch-xray.sh` | Fetches the pinned Xray binary for conformance tests |
| `docs/` | Engine design and the decisions that govern it |

## Build profiles

| Profile | Build tags |
|---|---|
| `client` | `with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor` |
| `server` | `with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor` |
| `awg` | `with_wireguard,with_awg,with_gvisor` |
| `full` | `with_utls,with_quic,with_xhttp,with_wireguard,with_awg,with_gvisor,with_lx_chain` |

Default desktop `client` builds include `AWG_TAGS` (`with_wireguard,with_awg,with_gvisor`) per umbrella ADR-0035, matching `Makefile`.

## Development

```sh
make tools        # golangci-lint, gitleaks into ./.tools
make hooks        # enable git hooks
make check        # fetch sources, fmt, vet, lint, tests (-race), secrets
make test-xray    # conformance tests against the pinned Xray
```

Read [AGENTS.md](AGENTS.md) and [CONTRIBUTING.md](CONTRIBUTING.md) before contributing.

## Module boundary

`meshbox` never imports MeshVPN control-plane code (`core/`), and the control plane never
imports `meshbox`; the client and the node daemon assemble both (ADR-0029). The module path is
currently `meshvpn.local/engine`.
