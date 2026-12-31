# QUIC server limits (E-07)

Default to 256 incoming bidirectional streams per connection and 256
unidirectional streams for TUIC. Hysteria2 starts with 256 KiB per stream
and 1 MiB per connection, retaining automatic growth to the old maxima.
Existing explicit QUIC options still apply. Limit HTTP/3 headers to 32 KiB
and concurrent pre-auth handlers to 16 per connection.

Both servers admit at most 256 UDP associations per connection. Drop new IDs
at capacity, keep existing traffic flowing and serialize admission with
cleanup. A late close callback must not remove a replacement association.
Run TestServerResourceLimits in both vendored packages.
