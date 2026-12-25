# sing-vmess-0002-vision-halfclose.patch

Implements `CloseWrite()` on `vless.VisionConn` in `github.com/sagernet/sing-vmess`
`v0.2.9-0.20261130040717-f97239c0f17e`. Applied by `third_party/fetch.sh`.

## What it changes

- `vless/vision.go`: adds `(*VisionConn).CloseWrite()` which acquires
  `writeAccess`, tracks `writeClosed` (preventing post-`CloseWrite` writes and
  making repeated `CloseWrite` idempotent), and unwraps `N.UnwrapCountWriter`
  followed by `N.UnwrapWriter` to call `CloseWrite()` (or `Close()` if not
  `N.WriteCloser`) on `c.netConn` when `c.directWrite.Load()` is set, or on
  `c.Conn` while still in Vision padding mode.
- `vless/service.go`, `vless/client.go`: adds `CloseWrite()` to `serverConn`
  and `Conn` so VLESS headers are flushed before delegating `CloseWrite()` when
  the underlying writer supports half-close (fixing 0-byte server-first
  half-close).
- `vless/vision_halfclose_test.go` (new): unit tests covering `CounterConn`
  unwrapping, `directWrite` serialization with `Write()`, post-`CloseWrite`
  rejection, and pre-response `serverConn.CloseWrite()`.
