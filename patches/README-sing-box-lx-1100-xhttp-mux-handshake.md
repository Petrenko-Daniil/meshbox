# sing-box-lx-1100-xhttp-mux-handshake.patch

Keeps established XHTTP sessions whose inbound handler runs for the whole
session (VLESS/VMess `mux.cool` / XUDP, `sing-mux`) from being dropped by the
pre-handshake janitor after `preHandshakeTimeout` (10 s). Applied by
`third_party/fetch.sh` after `sing-box-lx-1000-xmux-http2-close.patch`.

## Problem

`sing-box-lx-0910-xhttp-server-hardening.patch` marked a session as handshaken
only when `handler.NewConnectionEx` returned. For plain TCP and UDP requests
the VLESS/VMess inbound returns as soon as the connection is routed, but for a
mux request (`vmess.HandleMuxConnection`, `sing-mux` `Service.NewConnectionEx`)
it stays inside the call until the whole mux session ends. The janitor then saw
an authenticated, active mux session as "never handshaken" and closed it after
`min(server_session_timeout, 10s)`, tearing down every mux / XUDP stream
carried by it.

## What it changes

- `transport/v2rayxhttp/server_session.go`:
  - `serverConn` implements `N.HandshakeSuccess` (`HandshakeSuccess() error`),
    calling `session.markHandshakeDone()`. Paired with
    `sing-vmess-0003-mux-handshake-success.patch` and `common/mux/router.go`,
    authenticated `CommandMux` (XUDP / `mux.cool`) and `sing-mux` sessions
    leave pre-handshake immediately upon authentication, even before any
    downstream bytes are written (e.g. idle carriers or delayed/one-way UDP).
  - `serverConn.Write` also calls `session.markHandshakeDone()` after the first
    successful downstream write so any other long-lived handler that answers an
    authenticated client leaves pre-handshake as well. Handler return continues
    to mark handshake completion as before.
- `common/mux/router.go`:
  - Calls `N.ReportHandshakeSuccess(conn)` before entering long-lived
    `r.service.NewConnectionEx` / `NewConnection` for `mux.Destination`.
- `transport/v2rayxhttp/server_handshake_test.go` (new):
  - `TestServerMuxSessionOutlivesPreHandshakeTimeout`: covers `packet-up`,
    `stream-up`, and `stream-one` for both blocking echo handlers (via `Write`)
    and authenticated idle handlers (via `N.ReportHandshakeSuccess` with no
    downstream write until after the timeout), and verifies an unanswered
    pre-handshake handler is still dropped.
