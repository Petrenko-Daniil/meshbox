# sing-box-lx-2300-xhttp-probing-resistance.patch

Hardens the meshbox XHTTP server (`transport/v2rayxhttp`) against active
probing and eliminates recognisable defaults (audit finding E-09), intentionally
departing from Xray v26.11.9 server behaviour where Xray leaks transport
identity before inner VLESS authentication. Applied by `third_party/fetch.sh`
after `sing-box-lx-2200-xhttp-dos-tests.patch`.

## What it changes

- `transport/v2rayxhttp/server.go`:
  - Rejects empty or root `"/"` server `path` values in `NewServer` so an
    unconfigured inbound cannot expose the entire origin.
  - Replaces status-differentiated rejections (`400`/`408`/`409`/`413`/`503`)
    and Go's default `http.NotFound` signature with a uniform minimal HTML
    `404 Not Found` (`Content-Type: text/html; charset=utf-8`, explicit
    `Content-Length`, no `X-Content-Type-Options: nosniff`, no
    `"404 page not found"` body) and zero transport headers.
  - Removes unauthenticated CORS preflight handling (`OPTIONS` with
    `Access-Control-Request-Method`) and `Access-Control-Allow-*` response
    headers, and stops emitting the default `X-Padding: XXXX...` header in
    non-obfs mode (`x_padding_obfs_mode: false`). Configured obfs padding is
    written only on authenticated responses.
  - Tightens path and padding matching: non-path placements require exact base
    path or `<base>/...` (no sibling prefix matches), empty-session probes
    (`GET`/`HEAD` on `<base>/`, `<base>//`, `<base>//0`) and `HEAD` uploads are
    rejected immediately as `404`, and malformed `Referer` headers no longer
    fall through to other placements.
  - Defers HTTP `200 OK` and all downlink/upload response headers until inner
    VLESS authentication succeeds across all three modes (`stream-one`,
    `stream-up`, and `packet-up` — including holding unauthenticated `GET`
    downloads, `stream-up` keepalives/responses, and `packet-up` POSTs until
    authentication or `preHandshakeTimeout`, then returning plain `404` on
    failure).
- `transport/v2rayxhttp/server_session.go`:
  - Tracks `authenticated` separately from `handshakeDone` (so failed
    handshakes that close `conn` never count as authenticated), adds
    `markAuthenticated()` / `waitAuthenticated()` with a per-session
    `maxPreAuthWaiters` (16) cap, restricts global-buffer bypass to
    authenticated sessions, and defers `serverConn` header writes until
    authentication or first downstream write.
- `transport/v2rayxhttp/server_test.go`, `transport/v2rayxhttp/server_handshake_test.go`:
  - Replaces `TestServerXrayProbingParity` with `TestServerProbingResistance`
    verifying wrong-path indistinguishability across all probing vectors, and
    updates existing unit/DoS/handshake tests for uniform `404` rejections and
    authenticated `packet-up`/download deferral.
