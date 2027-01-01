# sing-box-lx-1500-xhttp-packetup-dos.patch

Fixes XHTTP `packet-up` stalled-body global buffer lockout and unbounded
`allowsGlobalBypass` allocation (audit finding E-01). Applied by
`third_party/fetch.sh` after `sing-box-lx-1400-httpupgrade-xray-compat.patch`.

## What it changes

- `transport/v2rayxhttp/server_session.go`:
  - Replaces `allowsGlobalBypass` with single-flight `claimGlobalBypass`: at
    most one in-flight request per authenticated (`handshakeDone`) session may
    bypass `maxGlobalBufferedBytes` for `nextSeq`; unauthenticated sessions can
    never bypass the global buffer cap.
- `transport/v2rayxhttp/server.go`:
  - `readUplinkBody` no longer pre-allocates `make([]byte, ContentLength)` or
    pre-reserves `ContentLength` in `globalBufferedBytes`; it reads body chunks
    starting from `initialStreamReadSize` (512 B) and charges `globalBufferedBytes`
    only as bytes arrive.
  - Bounds `packet-up` body reads with `http.ResponseController.SetReadDeadline`
    (`preHandshakeTimeout` before handshake, `sessionTimeout` after) and aborts
    immediately when `session.done` or `request.Context()` closes; resets the
    deadline on clean EOF for HTTP/1.1 keep-alive and sets `Connection: close`
    on partial/timed-out HTTP/1.1 reads.
  - Adds `uplinkMetaDecodedBound` to validate combined header + cookie uplink
    metadata sizes before session creation or base64 decoding, checks global
    buffer capacity before decoding metadata, and bounds cookie decoding by
    `maxEachPost - len(headerPayload)`.
- `transport/v2rayxhttp/server_test.go`:
  - Updates `TestServerDoSHardening/global-buffer-limit` for authenticated
    bypass and adds `TestServerPacketUpStallAndBypassDoS`.
