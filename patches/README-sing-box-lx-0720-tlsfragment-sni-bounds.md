# sing-box-lx-0720-tlsfragment-sni-bounds.patch

Validates `extensions`, `server_name_list`, and `host_name` lengths when
parsing the TLS ClientHello SNI extension in `common/tlsfragment/index.go`, on
top of sing-box-lx `v1.14.9-lx.54` with patches 0001 through 0710. Applied by
the engine fetch script.

## Why

`indexTLSServerNameFromExtensions` in `common/tlsfragment/index.go` had three
bounds defects:

1. `sniLen` was stored in `MyServerName.Length` without checking that `sniLen`
   fit inside the SNI extension (`sex`) or `server_name_list`. Callers such as
   `sniffGuardDelaySplit` in `common/tls/sniff_guard_lx.go` compute
   `serverName.Index + serverName.Length/2`, which could exceed the packet
   length on a malformed ClientHello and panic in `b[:split]`.
2. `ServerName` was constructed from all remaining bytes of `sex`
   (`string(sex)`) instead of `sniLen` bytes, leaking trailing bytes or
   additional `ServerName` entries after the first `host_name` into
   `ServerName`.
3. `server_name_list` length (`sex[0:2]`) and `extensions` length (`exs[0:2]`)
   were not checked for exact consistency with their enclosing slices.

## What it changes

- `common/tlsfragment/index.go`:
  - Requires `len(exs) == int(exsLen)` in `indexTLSServerNameFromExtensions`.
  - Checks `2+int(sniListLen) == len(sex)` and `int(sniListLen) >= 3` for the
    `server_name_list` header.
  - Checks `int(sniLen) <= len(sex)` after stripping `sniExtensionHeaderLen`
    and sets `ServerName: string(sex[:int(sniLen)])`, returning `nil` on any
    invalid length.
- Covered by `meshbox/tlsfragment_index_test.go`
  (`TestIndexTLSServerNameBoundsAndTrailingBytes`, `FuzzIndexTLSServerName`).
