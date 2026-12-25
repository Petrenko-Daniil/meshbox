# sing-box-lx-0900-xhttp-stream-one-server.patch

Adds `stream-one` (and `mode=auto` over REALITY) support to the meshbox XHTTP
server in `sing-box-lx` (`v1.14.9-lx.54` with prior patches). Applied by
`third_party/fetch.sh` after `sing-box-lx-0820-xhttp-halfclose.patch`.

## Why

In Xray v26.11.9, clients configured with `mode: "auto"` over REALITY select
`stream-one` (a single bidirectional HTTP stream on the base path with no
session id). Previously the server refused `mode: "stream-one"` at config time
and rejected `stream-one` requests with HTTP 400.

## What it changes

- `transport/v2rayxhttp/server.go`:
  - Accepts `mode: "stream-one"` in `NewServer`.
  - Routes `POST`/`PUT`/non-preflight `OPTIONS` requests with empty `sessionID`
    and `seqStr` (while rejecting `GET` without a session id and non-empty `seq`
    without a session id) to `serveStreamOne`, keeping all `host`, `path`, and
    `x-padding` checks identical to `stream-up`.
  - Matches Xray v26.11.9 server mode acceptance/rejection rules: `auto` accepts
    all modes; `stream-one` accepts `stream-one` only (rejects `GET` download,
    `stream-up`, `packet-up`); `stream-up` accepts `stream-up` and `stream-one`
    (rejects `packet-up`); `packet-up` accepts `packet-up` only (rejects
    `stream-one` and `stream-up`).
  - Tracks `stream-one` sessions against `server_max_sessions`, enables HTTP/1.1
    full-duplex, pumps `request.Body` in bounded chunks into `serverSession`,
    and aborts stalled body reads on close via `ResponseController.SetReadDeadline`
    for both `stream-one` and `stream-up`.
- `transport/v2rayxhttp/server_session.go`:
  - Tracks `streamOne` and `handshakeDone` on `serverSession` so `janitor` drops
    stalled/unauthenticated bodies after `server_session_timeout`.
- `transport/v2rayxhttp/server_test.go`:
  - Updates mode/rejection expectations and adds `TestServerStreamOne` and
    `TestServerStreamOneLimitsAndTimeouts` (HTTP/1.1 & HTTP/2 half-close,
    `server_max_sessions`, `server_max_header_bytes`, backpressure, stalled-body
    timeout, and close unblocking without goroutine leaks).
