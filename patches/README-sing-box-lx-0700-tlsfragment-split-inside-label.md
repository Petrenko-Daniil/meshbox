# sing-box-lx-0700-tlsfragment-split-inside-label.patch

Fixes SNI label splitting and public-suffix trimming in `common/tlsfragment` on
top of sing-box-lx `v1.14.9-lx.54` with patches 0001, 0100, 0200, 0300, 0400,
0500, and 0600. Applied by the engine fetch script.

## Why

Upstream `tlsfragment` (`common/tlsfragment/conn.go`) had three defects when
picking ClientHello split points around the SNI hostname:

1. `splitAt := rand.Intn(len(split))` could pick `0`, placing the cut before
   the first byte of a label and leaving that label intact in the next
   fragment/record (including the whole SNI when it was the only label cut).
2. `splits[:len(splits)-strings.Count(serverName.ServerName, ".")]` counted the
   dots in the entire SNI rather than in `publicSuffix`. For multi-label domains
   such as `www.youtube.com`, `www.example.co.uk`, or `a.b.example.test`, only
   the leftmost label remained in `splits` and the registrable domain stayed
   intact and visible to DPI.
3. Single-character labels (such as `x.com`), bare public suffixes, IPs,
   dotless names, trailing dots, and empty SNIs could leave labels intact, panic
   in `rand.Intn(0)` / `splitIndexes[0]`, or fail to split the SNI.

## What it changes

- `common/tlsfragment/conn.go`:
  - Computes `publicsuffix.List.PublicSuffix(strings.ToLower(serverName.ServerName))`
    and trims only `strings.Count(publicSuffix, ".") + 1` trailing labels when
    that count is strictly less than `len(splits)` (preserving IP literals,
    dotless hostnames, and bare public suffixes).
  - Splits every multi-byte remaining label strictly inside (`1..len(split)-1`).
  - Splits after the final single-byte label before the public suffix when
    more SNI bytes follow (`currentIndex+1 < sniEnd`), so short registrable
    domains like `x.com` never stay intact in one fragment.
  - Falls back to a strict interior SNI split (`1..len(ServerName)-1`) when no
    label split was produced, and writes `b` directly without empty TLS
    handshake records or panics when no interior split exists (`len <= 1`).
- Covered by `meshbox/tlsfragment_test.go`
  (`TestTLSFragmentSplitInsideLabelAndPublicSuffix`,
  `TestTLSFragmentSecondClientHelloWithDummyCCS`,
  `TestTLSFragmentEdgeCasesNoPanicNoEmptyRecord`).
