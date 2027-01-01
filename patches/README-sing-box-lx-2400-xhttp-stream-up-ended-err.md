# sing-box-lx-2400-xhttp-stream-up-ended-err.patch

Wraps `net.ErrClosed` in `v2rayxhttp`'s `errUploadStreamEnded` error so callers
classifying closed or stale connections (such as `E.IsClosed` and keep-alive
probes) recognize a server-ended `stream-up` upload stream as closed instead of
a hard failure. Applied by `third_party/fetch.sh` after
`sing-box-lx-2300-xhttp-probing-resistance.patch`.

## Root cause

Since `sing-box-lx-0910-xhttp-server-hardening.patch` (preserved by `2300`),
`serveStreamUp` defers `200 OK` until an authenticated keepalive or session
exit, matching Xray v26.11.9 and preventing unauthenticated probing leaks.
When the server closes an authenticated `stream-up` session (e.g. the upstream
target closed an idle keep-alive socket) before a keepalive fires, it sends
`HEADERS(200, END_STREAM)` on the upload stream while `RoundTrip` is still
waiting. `x/net/http2` returns `noBody`, so `drainAndClose(upResp.Body)`
finishes immediately and calls `conn.uploadFailed(errUploadStreamEnded)`.
Because `errUploadStreamEnded` did not wrap `net.ErrClosed`, the next write on
the stale conn failed without matching closed/stale checks.

Before `0910`, `serveStreamUp` flushed `200 OK` immediately, which hid this
error behind a separate latent bug: `readCloser.Close()` in `client.go` is a
no-op, so `transportResponseBody.Close()` blocked on `<-cs.donec` until the
next `Write` unblocked `writeRequestBody`, letting `Read` return `io.EOF`
first. (Fixing `readCloser.Close()` without clobbering `uploadFailed` causes
is left as a separate change.)

## What it changes

- `transport/v2rayxhttp/conn.go`:
  - Changes `errUploadStreamEnded` from `E.New(...)` to `E.Cause(net.ErrClosed, ...)`.
- `transport/v2rayxhttp/audit_test.go`:
  - Asserts `errors.Is(err, net.ErrClosed)` alongside `errUploadStreamEnded` in
    `TestStreamUpEndedUploadFailsWrite`.
  - Adds `TestStreamUpDeferredEndFailsWriteWithErrClosed` covering the
    deferred `200 OK` + `END_STREAM` upload closure path.
