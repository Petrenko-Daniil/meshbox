# sing-vmess-0004-vision-checkptr.patch

Removes `uintptr`-to-`unsafe.Pointer` arithmetic in `vless.NewVisionConn` so
Vision runs cleanly under Go's `-race` (`-d=checkptr`) without disabling
`checkptr`. Applied by `third_party/fetch.sh` after
`sing-vmess-0003-mux-handshake-success.patch`.

## Why

`NewVisionConn` previously converted the `uintptr` returned by `tlsRegistry`
entries back to `unsafe.Pointer(reflectPointer + input.Offset)` and
`unsafe.Pointer(reflectPointer + rawInput.Offset)`. Converting a `uintptr`
back to `unsafe.Pointer` violates Go's pointer rules and crashes under `-race`
with `fatal error: checkptr: pointer arithmetic result points to invalid
allocation` in `TestHalfClose*`, `TestVision*`, `TestXrayVLESSReality`,
`TestXrayVLESSXUDP`, `sing-vmess/vless`, and
`sing-box/protocol/vless/encryption`.

## What it changes

- `vless/vision.go`: keeps `tlsRegistry`'s unexported variable name and
  signature unchanged (preserving `//go:linkname` compatibility with
  `sing-box-lx`'s `protocol/vless/encryption/lx_vision.go`), locates the
  matching live struct value along `tlsConn`'s `N.CastReader` upstream chain
  and anonymous embedded fields via `findReflectStruct`, validates the `input`
  (`bytes.Reader`) and `rawInput` (`bytes.Buffer`) field types, and takes
  their addresses via `FieldByName(...).Addr().UnsafePointer()`.
- `vless/vision_checkptr_test.go`, `vless/vision_checkptr_utls_test.go` (new):
  regression tests verifying `NewVisionConn` over direct and wrapped
  `*tls.Conn`, `*utls.UConn`, and `*utls.Conn` under `-race` with `checkptr`
  enabled.
