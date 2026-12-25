# sing-box-lx-0910-xhttp-server-hardening.patch

Hardens the meshbox XHTTP server in `sing-box-lx` (`v1.14.9-lx.54` with prior
patches) against post-`ServeHTTP` HTTP/2 `ResponseController` panics,
pre-handshake session exhaustion, idle connection / stalled keepalive hangs,
and active-probe behavioral divergence from Xray v26.11.9. Applied by
`third_party/fetch.sh` after `sing-box-lx-0900-xhttp-stream-one-server.patch`.

## What it changes

- `transport/v2rayxhttp/server_session.go`:
  - Guards `serverConn.controller` (`http.ResponseController`) with
    `controllerAccess` and `finished` in `finish()`, `SetWriteDeadline()`, and
    `SetDeadline()` (returning `net.ErrClosed` once `finish()` has completed)
    so neither the `finish` grace timer nor post-`ServeHTTP` relay calls can
    dereference a cleared HTTP/2 `responseWriter` stream state.
  - Adds `preHandshakeTracked` and `isHandshakeDone()`, passes
    `preHandshakeTimeout` into `expired()`, and lazily allocates the `packets`
    map in `pushLocked()` to avoid upfront allocation for idle sessions.
- `transport/v2rayxhttp/server.go`:
  - Caps concurrent pre-handshake sessions via `maxPreHandshakeSessions()`
    (`max(4, maxSessions/4)`, or `maxSessions` when `<= 4`) and expires
    unauthenticated pre-handshake sessions after `preHandshakeTimeout`
    (`min(sessionTimeout, 10s)`), decrementing `preHandshakeCount` in
    `finishPreHandshake` and `removeSession`. Uses a small initial read buffer
    (`initialStreamReadSize = 512`) in `pumpStreamBody` before data/handshake.
  - Sets `http.Server.IdleTimeout` (`defaultServerIdleTimeout = 300s`) without
    cutting active streams, and wraps `stream-up` keepalive writes/flushes in
    `responseGuard` with bounded `streamUpWriteTimeout` write deadlines and
    `controllerAccess`/`finished` protection.
  - Aligns probing parity with Xray v26.11.9: routes empty `sessionID`
    (including `GET` and `<base>//` paths) to `serveStreamOne`, keeps
    non-`GET` methods on `stream-up`, preserves Xray's `Referer` fallback, and
    withholds `200 OK` on `stream-one` and `stream-up` until first downstream
    write or completion.
- `transport/v2rayxhttp/server_test.go`:
  - Adds `TestServerConnDeadlineAfterFinishNoPanic`,
    `TestServerPreHandshakeLimitAndTimeout`,
    `TestServerIdleTimeoutAndKeepaliveDeadline`, and
    `TestServerXrayProbingParity`, and updates `stream-one` / `stream-up`
    helpers in existing tests for deferred `200 OK` headers.
