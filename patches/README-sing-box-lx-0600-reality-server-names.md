# sing-box-lx-0600-reality-server-names.patch

Adds multi-SNI support (`server_names`) to REALITY server inbounds on top of
sing-box-lx `v1.14.9-lx.54` with patches 0001, 0100, 0200, 0300, 0400, and 0500.
Applied by the engine fetch script.

## Why

Upstream sing-box and `sing-box-lx` populate `utls.RealityConfig.ServerNames`
with a single-entry map built solely from `InboundTLSOptions.ServerName`, even
though the vendored `utls.RealityConfig` already matches incoming ClientHello
SNIs against `ServerNames map[string]bool`. Supporting multiple accepted SNIs
on a REALITY inbound therefore requires exposing a list option on
`InboundRealityOptions` and populating `tlsConfig.ServerNames` from it.

## What it changes

- `option/tls.go`: adds `ServerNames badoption.Listable[string]`
  (`json:"server_names,omitempty"`) to `InboundRealityOptions`.
- `common/tls/reality_server.go`: populates `tlsConfig.ServerNames` from
  `options.Reality.ServerNames` when non-empty (plus `options.ServerName` if
  also set, and sets `tlsConfig.ServerName` to the first non-empty entry when
  `options.ServerName` is empty). When `options.Reality.ServerNames` is empty,
  preserves the existing `map[string]bool{options.ServerName: true}` behavior.
- `common/tls/reality_server_names_test.go` (new): verifies `NewRealityServer`
  config combinations (legacy single `ServerName`, multiple
  `Reality.ServerNames`, combined, and empty default) and real REALITY
  handshakes accepting multiple SNIs while rejecting an unlisted SNI.
