# sing-box-lx-1200-xhttp-server-dos.patch

Hardens the meshbox XHTTP server against packet-up pre-session body allocation
and global memory exhaustion, single-source pre-handshake slot lockout, and
unbounded pending push buffering. Applied by `third_party/fetch.sh` after
`sing-box-lx-1100-xhttp-mux-handshake.patch`.

## What it changes

- `transport/v2rayxhttp/server.go`:
  - `servePacketUp` now parses `seq`, validates uplink header/cookie metadata and
    `Content-Length`, and admits or looks up the session via
    `upsertSessionForSource` before reading the request body, discarding a
    newly created unused session if reading or pushing fails.
  - Adds a global upload buffer budget (`maxGlobalBufferedBytes`, defaulting to
    `defaultServerMaxGlobalBufferedBytes` = 64 MiB, or `maxBufferedBytes` if
    larger) charged across all in-flight `packet-up` reads and buffered/pending
    session payloads (both `packet-up` and `stream-up`/`stream-one`), while
    still admitting the next expected `seq` of a session with already-buffered
    packets so out-of-order streams can drain.
  - Adds a per-source pre-handshake session cap (`maxPreHandshakePerSource`,
    `min(maxPreHandshake, max(2, maxPreHandshake/4))` — 64 of 256 at default
    `maxSessions=1024`) keyed by the normalized TCP peer IP (`request.RemoteAddr`,
    ignoring `X-Forwarded-For`), allowing bursts from shared CDN edge IPs while
    preventing a single source from exhausting all pre-handshake slots.
- `transport/v2rayxhttp/server_session.go`:
  - Tracks `pendingBytes` and `pendingCount` for pushes waiting in
    `pushLocked`, counts `pendingBytes` in `fitsLocked`, bounds waiting pushes
    against `maxBytes`/`maxPackets` (`canWaitLocked`, allowing at most one
    initial waiting push when `buffered` is full), and releases global buffer
    accounting on duplicate/rejected pushes, `Read`, and `close`.
- `transport/v2rayxhttp/server_test.go`:
  - Adds `TestServerDoSHardening` covering rejected `packet-up` requests not
    reading the body, global buffer limit enforcement and draining, per-source
    pre-handshake caps without cross-source lockout, and bounded pending pushes.
