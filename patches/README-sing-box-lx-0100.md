# sing-box-lx-0100-xhttp-server.patch

Server side of the XHTTP transport for meshbox, on top of sing-box-lx
`v1.14.9-lx.54` (`dc30a97840f0d3cf0887334927ad42ae5f942d10`). Applied by the
engine fetch script (`patch -p1`, patches in name order).

## What it changes

- `transport/v2ray/registry.go`, `transport.go`: `RegisterServer`, a server
  transport registry symmetric to lx's `RegisterClient`. The upstream
  `NewServerTransport` switch is replaced by a lookup; built-in types
  (http, ws, quic, grpc, httpupgrade) register exactly as before.
- `transport/v2rayxhttp/register.go`: registers the `xhttp` server under the
  existing `with_xhttp` build tag.
- `transport/v2rayxhttp/server.go`, `server_session.go`: the server.
  - TLS or Reality terminated by the transport; HTTP/1.1 and prior-knowledge
    HTTP/2 (`http.Protocols`) on the decrypted connection, as Xray does.
  - Modes `stream-up` and `packet-up` (`mode` empty/auto accepts both);
    `stream-one` (POST without session) and HTTP/3 are refused.
  - Session/seq placements, uplink data placements (body/header/cookie/auto),
    X-Padding validation (legacy Referer and obfs modes, tokenish ±2) and
    response padding/CORS headers follow Xray-core v26.11.9 `splithttp/hub.go`.
  - packet-up reassembly by sequence number; duplicates dropped; stream-up
    bodies go through the same buffer. Backpressure instead of errors: a push
    that does not fit waits for the reader, the next-needed seq is always
    admitted.
  - GC: a session without a download GET, or stuck on a missing seq while
    later packets wait, is dropped after `server_session_timeout` (30s). The
    download ends with the session; the session ends with the download.
  - Limits: `server_max_sessions` (1024), `server_max_buffered_bytes` per
    session (4 MiB, at least one `sc_max_each_post_bytes`),
    `sc_max_buffered_posts` (30), `sc_max_each_post_bytes` (413 above it).
  - Source address is the TCP peer; `X-Forwarded-For` is not trusted.
- `option/v2ray_xhttp.go`: the three `server_*` fields above.
- `transport/v2rayxhttp/server_test.go`: unit tests (routing, validation,
  reorder, limits, GC, stream-up).

Conformance against the pinned Xray client and our client:
`meshbox/xray_xhttp_test.go` (`make test-xray`) and the XHTTP server conformance tests of the MeshVPN client.

## Clients

Clients must pick `stream-up` or `packet-up` explicitly: Xray and lx in mode
`auto` with Reality choose `stream-one`, which this server does not serve.
