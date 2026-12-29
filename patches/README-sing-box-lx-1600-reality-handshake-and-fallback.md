# sing-box-lx-1600-reality-handshake-and-fallback.patch

Hardens `RealityServer` against pre-auth handshake stalls, 0-byte upstream
dial amplification, and unbounded fallback proxying, and clears inherited
`ReadHeaderTimeout` deadlines on fallback entry (audit findings E-02 and E-08).
Applied by `third_party/fetch.sh` after `sing-box-lx-1500-xhttp-packetup-dos.patch`.

## What it changes

- `submodules/utls/reality.go`:
  - Reads the initial client bytes with `ctx` deadline/cancellation BEFORE
    calling `config.DialContext`, passing buffered bytes into `realityMirrorConn`
    so 0-byte connections never dial `HandshakeServer`.
  - Applies `ctx.Deadline()` to `conn` and `target` across `readClientHello`
    and `readClientFinished`, aborts immediately without entering fallback on
    handshake timeout, and clears the deadline once handshake succeeds.
  - On entering fallback, clears handshake and inherited deadlines (such as
    `net/http`'s `ReadHeaderTimeout`) on `underlying` and `target` and enforces
    a bidirectional `FallbackIdleTimeout` via `fallbackIdleConn` with clean
    half-close/teardown.
- `common/tls/reality_server.go`:
  - Sets default `FallbackIdleTimeout` (90 s) and fallback rate limits
    (`AfterBytes: 2 MiB`, `BytesPerSec: 128 KiB/s`, `BurstBytesPerSec: 256 KiB/s`)
    so active probes see full speed while open-proxy abuse is bounded.
  - Ensures `ServerHandshake` always derives a deadline from `c.handshakeTimeout`
    when the caller context has none.
- `common/tls/reality_server_test.go`:
  - Adds unit tests for 0-byte no-dial timeout, partial ClientHello timeout,
    fallback deadline clearing across simulated `ReadHeaderTimeout`, and
    `FallbackIdleTimeout` reaping.
- `third_party/fetch.sh`:
  - Resets pinned `sing-box-lx` submodules in the reuse path before applying
    patches so patches touching `submodules/` re-apply cleanly.
