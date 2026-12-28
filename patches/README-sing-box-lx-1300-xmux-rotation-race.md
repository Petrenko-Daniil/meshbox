# sing-box-lx-1300-xmux-rotation-race.patch

Fixes a race in XHTTP XMUX client rotation where `openUsage` was incremented
after releasing the pool mutex. Applied by `third_party/fetch.sh` after
`sing-box-lx-1200-xhttp-server-dos.patch`.

## Problem

`Client.DialContext` acquired an `*xmuxClient` via `trace.acquire` (which
unlocked `xmuxManager.access`) and only then called `xmuxClient.addOpenUsage(1)`.
Between those two steps, a concurrent dial or `xmuxManager.Close` could evict
the newly handed-out connection (for example when `c_max_reuse_times=1` set
`leftUsage=0` or when `h_max_request_times` / `h_max_reusable_secs` / `failing`
tripped), see `openUsage <= 0`, and close the underlying connection before the
acquiring goroutine started its stream; concurrent dials could also both see
`openUsage < max_concurrency` and exceed `max_concurrency`.

## What it changes

- `transport/v2rayxhttp/xmux.go`:
  - `acquire(reserveUsage bool)` increments `client.addOpenUsage(1)` while still
    holding `m.access` when `reserveUsage` is true (`getContext` and
    `acquireContext`), while `get()` continues to pass `false` for unit tests
    that manage `openUsage` explicitly.
- `transport/v2rayxhttp/conntest_lx.go`:
  - `newDetachedClient()` initializes `openUsage: 1` so `trace.acquire` always
    returns a connection with its stream slot already claimed.
- `transport/v2rayxhttp/client.go`:
  - Removes the unlocked `xmuxClient.addOpenUsage(1)` call after `trace.acquire`.
- `transport/v2rayxhttp/xmux_test.go`:
  - Adds `TestXmuxRotationRace` covering concurrent `Client.DialContext` calls
    under `c_max_reuse_times=1` and `max_concurrency=1`.
