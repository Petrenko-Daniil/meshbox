# sing-box-lx-0500-local-handlers.patch

In-process local route handlers can be registered on a running router, on top of
sing-box-lx `v1.14.9-lx.54` with patches 0001, 0100, 0200, 0300, and 0400.
Applied by the engine fetch script.

## What it changes

- `route/local_handlers.go` (new): `LocalHandler` (name, matcher, TCP handler,
  UDP packet handler), immutable copy-on-write `localHandlerTable` behind an
  atomic pointer, `Router.RegisterLocalHandler` (returns an idempotent
  unregister closure), `matchLocalHandler`, `dispatchLocalConnection`, and
  `dispatchLocalPacketConnection`.
- `route/local_handlers_test.go` (new): verifies registration order,
  unregistration, TCP/UDP/ICMP isolation, `PreMatch` fallback, and concurrent
  safety under `-race`.
- `route/router.go`: adds `localHandlers` and `localHandlersMu` fields to
  `Router` without changing the `adapter.Router` interface.
- `route/route.go`:
  - `routeConnection` and `routePacketConnection` check registered local
    handlers before evaluating the route rule table and dispatch matching flows
    in-process after running connection trackers (with nil outbound) and
    reporting handshake success (matching `route/dns.go`).
  - `PreMatch` returns `PreMatchContinue` for TCP/UDP flows matching a local
    handler so flow fast-paths fall back to the stack and reach
    `RouteConnectionEx` / `RoutePacketConnectionEx`.
