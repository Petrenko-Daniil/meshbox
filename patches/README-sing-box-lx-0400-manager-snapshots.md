# sing-box-lx-0400-manager-snapshots.patch

Inbound and outbound manager list accessors return snapshots taken under the
manager lock, on top of sing-box-lx `v1.14.9-lx.54` with patches 0001, 0100,
0200, and 0300. Applied by the engine fetch script.

## What it changes

- `adapter/inbound/manager.go`: `Inbounds()` returns `slices.Clone(m.inbounds)`
  under `m.access.Lock()` instead of the internal slice.
- `adapter/outbound/manager.go`: `Outbounds()` returns
  `slices.Clone(m.outbounds)` under `m.access.RLock()` instead of the internal
  slice.

Returning the internal slice raced with concurrent `Create` and `Remove` calls
while callers iterated the returned list (for example during online seat
updates). `slices.Clone` preserves `nil` and detaches the caller's slice from
the manager's backing array.
