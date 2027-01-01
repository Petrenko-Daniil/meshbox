# sing-box-lx-0710-tlsfragment-keep-nodelay.patch

Stops disabling `TCP_NODELAY` after writing a fragmented ClientHello in
`common/tlsfragment`, on top of sing-box-lx `v1.14.9-lx.54` with patches 0001
through 0700. Applied by the engine fetch script.

## Why

At the end of `(*Conn).writeClientHello` in `common/tlsfragment/conn.go`,
`c.tcpConn.SetNoDelay(false)` was called unconditionally whenever `c.tcpConn !=
nil`. Go enables `TCP_NODELAY` on TCP sockets by default, so turning Nagle back
on left the connection with `TCP_NODELAY=0` for the rest of its lifetime — even
when only `record_fragment` was enabled (`splitPacket=false`) and `SetNoDelay`
had never been touched at the start of `writeClientHello`. With Nagle enabled,
subsequent small writes wait on Linux delayed ACKs (~40 ms per interaction).

## What it changes

- `common/tlsfragment/conn.go`: removes the unconditional
  `c.tcpConn.SetNoDelay(false)` call at the end of `writeClientHello` so
  `TCP_NODELAY` remains enabled after the handshake in both `record_fragment`
  and `fragment` modes.
- Covered by `meshbox/tlsfragment_test.go`
  (`TestTLSFragmentLoopbackHandshakeAndKeepNoDelay`).
