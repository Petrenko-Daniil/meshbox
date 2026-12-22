# sing-vmess-0001-vision-filter-race.patch

Fixes data races on `vless.VisionConn`'s TLS-filtering state between concurrent
`Read` and `Write` goroutines in `github.com/sagernet/sing-vmess`
`v0.2.9-0.20261130040717-f97239c0f17e`. Applied by `third_party/fetch.sh`.

## What it changes

- `vless/vision.go`: adds `filterAccess sync.Mutex` to `VisionConn` guarding
  the six fields shared between `Read` and `Write` (`numberOfPacketToFilter`,
  `isTLS`, `isTLS12orAbove`, `remainingServerHello`, `cipher`, `enableXTLS`).
- Guards `filterTLS` (via `filterTLS` / `filterTLSLocked`) and `needFilter()`
  checks in `Read`; returns immediately if `numberOfPacketToFilter <= 0` so
  concurrent calls cannot decrement past zero.
- In `Write` (which already holds `writeAccess`), runs `filterTLSLocked` and
  snapshots `isTLS`, `isTLS12orAbove`, `enableXTLS`, and
  `numberOfPacketToFilter` under `filterAccess` before releasing it, then
  passes the snapshotted `isTLS` into `padding()`.

Lock ordering: `Read` acquires only `filterAccess`; `Write` acquires
`writeAccess` then `filterAccess` (never held across I/O or sleep).

Matches the same shared-state bug class as Xray-core issue #7443
(`TrafficState.NumberOfPacketToFilter` shared between Vision reader and writer).
