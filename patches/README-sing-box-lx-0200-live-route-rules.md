# sing-box-lx-0200-live-route-rules.patch

Route rules of a running router can be replaced, on top of sing-box-lx
`v1.14.9-lx.54` with patches 0001 and 0100. Applied by the engine fetch script.

## What it changes

- `route/rules_live.go` (new): `ruleTable` (rules, match counters, and atomic
  reference count) behind an atomic pointer, `loadRules`, `acquireRules`,
  `releaseRuleTable`, `releaseRules`, `closeRuleTable` (closes a table once),
  and `Router.ReplaceRules`. The new rules are parsed, validated (outbound and
  DNS references must exist), and started before the swap; on error the old
  table stays in force and the new rules are closed. Old tables are closed only
  after all in-flight matches holding a reference finish. A rule that needs the
  process or neighbor finder is rejected if the router was not started with it.
- `route/rules_live_test.go` (new): verifies `ReplaceRules` defers closing old
  rules until in-flight `PreMatch` and `RouteConnectionEx` matches finish, and
  closes synchronously (propagating errors) when idle.
- `route/router.go`: the rule slice is replaced by the table; `validateRules`
  takes the rules to check; `Rules()` returns the current table's rules.
  Rules are closed through one scope hook that closes the current table.
- `route/route.go`: each match (TCP, UDP, PreMatch) acquires the table once
  and holds a reference while evaluating rules and updating counters, then
  releases it before handing the connection to the outbound or hijack handler.
- `route/reachability_lx.go`, `route/rule_hits_lx*.go`, and their tests: read
  or count against the snapshot the caller passes in.

Match counters belong to a table, so they restart at zero after a swap.
