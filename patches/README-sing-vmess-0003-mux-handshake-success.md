# sing-vmess-0003-mux-handshake-success.patch

Reports handshake completion (`N.ReportHandshakeSuccess`) on authenticated
VLESS and VMess `CommandMux` connections before entering the long-lived
`HandleMuxConnection` receive loop. Applied by `third_party/fetch.sh` after
`sing-vmess-0002-vision-halfclose.patch`.

## Why

For plain TCP and UDP requests, `vless.Service.NewConnection` and
`vmess.Service.NewConnection` return once the connection is handed to the
router, and the router's `ConnectionManager` reports handshake success. For
`CommandMux` (XUDP / `mux.cool`), `NewConnection` blocks inside
`HandleMuxConnection` for the lifetime of the mux session. Calling
`N.ReportHandshakeSuccess(conn)` right after authentication lets underlying
server transports with pre-handshake janitors (such as XHTTP's
`v2rayxhttp.serverConn` in `sing-box-lx-1100-xhttp-mux-handshake.patch`) move
the session out of the pre-handshake state immediately, even before the first
downstream packet is written.

## What it changes

- `vless/service.go`: calls `N.ReportHandshakeSuccess(conn)` in
  `case vmess.CommandMux` before `vmess.HandleMuxConnection`.
- `service.go`: calls `N.ReportHandshakeSuccess(conn)` in `case CommandMux`
  before `HandleMuxConnection`.
