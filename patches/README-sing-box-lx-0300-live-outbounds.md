# sing-box-lx-0300-live-outbounds.patch

Outbounds of a running box can be started and removed online, on top of
sing-box-lx `v1.14.9-lx.54` with patches 0001 and 0100 (and 0200, which does not
touch this file).

## What it changes

- `adapter/outbound/manager.go`:
  - `Start` keeps the box's lifecycle scope, as the inbound manager does.
  - `StartOutbound(tag)`: runs the lifecycle stages of an outbound created on a
    running box. Its dependencies (detour, group members) must exist. On a
    failed stage the outbound is removed again.
  - `Remove(tag)`: detaches and closes an outbound. It refuses the default
    outbound and any outbound that another outbound depends on. Routes that
    name the tag must be replaced before removal; the router checks them when it
    swaps its rules. The outbound lists are copied, not edited in place.

Replacing an outbound is done by creating a new tag and removing the old one.
A live object is never swapped under the tag that a group or a detour holds.
