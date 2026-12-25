# sing-box-lx-0810-route-halfclose-timeout.patch

Bounds the idle lifetime of half-closed TCP relay connections and propagates
external closes of the inbound side in `sing-box-lx` (`v1.14.9-lx.54` with
prior patches). Applied by `third_party/fetch.sh`.

## Why

Once `CloseWrite()` on REALITY, Vision, and XHTTP streams leaves the opposite
direction open to deliver a reply, a silent or hung peer (or a peer that stops
responding after partial output) would keep the remaining `connectionCopy`
goroutine parked forever in `Read()`, leaking goroutines, session tracking, and
file descriptors. Additionally, when the client upload direction has already
ended on the server (`done.Swap(true)` is false while `download` is still blocked
on `remoteConn.Read`), calling `KillSessions` or `RemoveUser` only closes the
tracked inbound `conn`; without propagation to `remoteConn`, the outbound socket
and download goroutine stay leaked until timeout.

## What it changes

- `route/conn.go`:
  - Adds `SetHalfCloseTimeout(time.Duration) time.Duration` backed by an
    `atomic.Int64` defaulting to 5 minutes (`defaultHalfCloseTimeout`), generous
    enough for long-polling/slow-backend half-closed TCP protocols while still
    bounding leaks.
  - Adds `halfCloseState` (`noteActivity`, `arm`, `onTimer`, `forceClose`, `stop`)
    with monotonic activity timestamps (`time.Since(epoch)`) and
    `closeWatcher` (`WatchClose(fn func()) (stop func() bool)`).
  - Wraps destination writes in `connectionCopy` with `bufio.NewCounterConn` so
    forward progress on the open half resets the inactivity timer across
    splice, vectorised, pooled, and early-handshake paths.
  - Arms `halfCloseState` when one copy direction exits cleanly with
    `CloseWrite()` before `done.Swap(true)` and stops it on full close, error,
    or write-handshake teardown.
- `route/conn_halfclose_timeout_lx_test.go` (new): unit tests verifying default
  5m timeout, activity resets across `ConnectionManager` plain TCP splice,
  vectorised, and early-handshake paths, `kickWriteHandshake` early EOF,
  silence teardown within the timeout, and `WatchClose` propagation.
