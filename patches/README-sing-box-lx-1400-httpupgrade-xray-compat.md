# sing-box-lx-1400-httpupgrade-xray-compat.patch

Allows Xray `httpupgrade` clients that include `Sec-WebSocket-Key` to connect
to the `v2rayhttpupgrade` server. Applied by `third_party/fetch.sh` after
`sing-box-lx-1300-xmux-rotation-race.patch`.

## Problem

Xray v26.11.9 sends browser-like WebSocket upgrade headers — including
`Sec-Websocket-Key` and `Sec-Websocket-Version: 13` — in its `httpupgrade`
client handshake, and proceeds with raw upgraded bytes after receiving a
`101 Switching Protocols` response with `Connection: upgrade` and
`Upgrade: websocket` (without requiring `Sec-WebSocket-Accept`).

`transport/v2rayhttpupgrade/server.go` rejected any request with a non-empty
`Sec-WebSocket-Key` header with HTTP 404 (`real websocket request received`),
breaking Xray client to meshbox server `httpupgrade` interoperability.

## What it changes

- `transport/v2rayhttpupgrade/server.go`: removes the `Sec-WebSocket-Key`
  rejection check in `(*Server).ServeHTTP`. `Sec-WebSocket-Accept` is
  intentionally still omitted so genuine RFC 6455 WebSocket clients reject the
  upgrade response instead of sending framed WebSocket traffic.
- Covered by `meshbox/protocols_conformance_test.go`
  (`TestXrayVLESSTransportsWSAndHTTPUpgrade/httpupgrade/xray-client-to-meshbox-server`).
