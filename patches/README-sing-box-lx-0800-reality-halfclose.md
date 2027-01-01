# sing-box-lx-0800-reality-halfclose.patch

Preserves the read half during `CloseWrite` on REALITY client and server
connections in `sing-box-lx` (`v1.14.9-lx.54` with prior patches). Applied by
`third_party/fetch.sh`.

## Why

Previously `realityClientConnWrapper.CloseWrite` (`common/tls/reality_client.go`)
and `realityConnWrapper.CloseWrite` (`common/tls/reality_server.go`) invoked
`c.Close()`, immediately tearing down the socket and dropping any server reply sent
after client write EOF.

Upstream added that workaround with a comment citing "memory leaks" on half-close
in the REALITY server: `*utls.Conn.CloseWrite()` (in `submodules/utls/conn.go`)
sends TLS `alertCloseNotify` and sets a past write deadline, without closing the
underlying TCP socket (`c.conn`). When one copy direction finishes cleanly in
`route/conn.go` (`finishConnectionCopy`) and calls `CloseWrite()`, the other
direction remains blocked in `Read()` until the peer responds or closes. If the
peer is silent or never closes the connection, upstream's `route` copy loop had
no half-close inactivity timeout, leaking the read goroutine and file
descriptors. Calling `CloseWrite()` safely on REALITY wrappers therefore relies
on the bounded half-close timeout in `sing-box-lx-0810-route-halfclose-timeout.patch`.

Note also that if a caller invokes `Close()` concurrently from another
goroutine while `CloseWrite()` is blocked flushing `alertCloseNotify` under
uTLS's 5-second write deadline (uTLS holds `halfConn` rather than aborting a
blocked syscall), `CloseWrite` alone would delay `Close()`. Tracking
`realityCloseState` (`closed atomic.Bool` and `closeWriteInFlight atomic.Int32`
with sequential atomic ordering) ensures `Close()` closes `NetConn()` first
whenever any `CloseWrite()` is in flight and `CloseWrite()` returns
`net.ErrClosed` once `Close()` has started, avoiding the check-then-act race.

## What it changes

- `common/tls/reality_client.go`: adds `realityCloseState` and replaces
  `realityClientConnWrapper.CloseWrite` / `Close()` to call
  `c.UConn.CloseWrite()` while closing `c.UConn.NetConn()` first if
  `CloseWrite()` is in flight during `Close()`.
- `common/tls/reality_server.go`: applies `realityCloseState` to
  `realityConnWrapper.CloseWrite` and `Close()`.
- `common/tls/reality_halfclose_test.go` (new): tests client-then-server and
  server-then-client REALITY half-close delivery, stalled-peer `Close()`
  unblocking `CloseWrite()`, post-close `CloseWrite()`, and concurrent races.
