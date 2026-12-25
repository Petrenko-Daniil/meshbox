# sing-box-lx-0820-xhttp-halfclose.patch

Implements `CloseWrite()` on client-side streamed XHTTP connections
(`streamConn` for `stream-one` and `splitConn` for `stream-up`) in
`sing-box-lx` (`v1.14.9-lx.54` with prior patches). Applied by
`third_party/fetch.sh`.

## Why

Neither `*streamConn` nor `*splitConn` implemented `CloseWrite()`, so `N.CloseWrite`
fell back to `Close()`, cancelling the shared connection context and aborting the
download stream before the server reply arrived. Both streamed modes already
have standard HTTP upload-EOF semantics in the existing wire format:
- `stream-one`: closing the `io.PipeWriter` signals EOF on the HTTP request body
  (`END_STREAM` in HTTP/2 or zero-length terminating chunk in HTTP/1.1) while
  keeping the response body open for the server reply.
- `stream-up`: closing the upload POST `io.PipeWriter` signals upload EOF so the
  server finishes `request.Body` (`session.closeUpload()`) while keeping the
  paired GET download stream open.

`packetConn` (`packet-up`, in `transport/v2rayxhttp/packetup.go`) intentionally
does not implement `CloseWrite()`: each write is an independent
`POST <path>/<session>/<seq>` request with no FIN/EOF framing in the Xray wire
format, and adding a custom signal would violate wire compatibility.

## What it changes

- `transport/v2rayxhttp/conn.go`: adds `(*streamConn).CloseWrite` and
  `(*splitConn).CloseWrite`, each checking post-close state, marking
  `writeDeadline` stopped/closed so deadlines cannot be re-armed afterwards,
  and closing `c.writer`.
- `transport/v2rayxhttp/halfclose_test.go` (new): tests `stream-one` (`http1` and
  `http2`), `stream-up` (including buffered flush and deadline interactions),
  post-`Close` `CloseWrite()`, and confirms `packet-up` does not implement
  `N.WriteCloser`.
