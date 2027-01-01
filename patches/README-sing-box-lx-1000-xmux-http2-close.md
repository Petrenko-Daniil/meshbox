# sing-box-lx-1000-xmux-http2-close.patch

Closes retired `http2XmuxConn` underlying connections promptly after the last
stream on an evicted XMUX HTTP/2 pool entry closes.

## Problem

When `xmuxManager` evicts a pooled HTTP/2 connection while streams are still
open on it (`c_max_reuse_times`, `h_max_request_times`, `h_max_reusable_secs`,
or pool close), `xmuxClient` defers teardown until `openUsage` reaches zero.
`conn.Close()` (notably `splitConn.Close()` for `stream-up`, and any stream
closed via `connCancel`) cancels the request context and immediately calls
`xmux.release()`. At that moment `golang.org/x/net/http2.ClientConn` may still
hold the cancelled stream in `cc.streams` for asynchronous teardown, so
`http2.Transport.CloseIdleConnections()` skips it, `http2XmuxConn.closed` is
already `true`, and the TCP socket remains open until `http2IdleConnTimeout`
(300 s).

## What it changes

- `transport/v2rayxhttp/http2.go`:
  - Adds `http2RetireCloseGrace` (200 ms) and `http2RetireCloseInterval` (10 ms),
    `newHTTP2TransportWithTracker`, and `newHTTP2XmuxConn`.
- `transport/v2rayxhttp/xmux.go`:
  - Tracks dialed `net.Conn` instances on `http2XmuxConn` (`trackedNetConn`).
  - `http2XmuxConn.Close()` still calls `CloseIdleConnections()` first; if any
    tracked connection remains open while `http2` finishes tearing down
    cancelled streams, `closeRemainingConns()` retries `CloseIdleConnections()`
    until idle or closes remaining connections after `http2RetireCloseGrace`.
- `transport/v2rayxhttp/client.go`:
  - Uses `newHTTP2XmuxConn(tlsDialer, xmuxConfig.keepAlivePeriod)`.
- `transport/v2rayxhttp/xmux_test.go`:
  - Adds `TestHTTP2XmuxConnClosesAfterCancelledStream`.
