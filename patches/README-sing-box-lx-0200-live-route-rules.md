# sing-box-lx-0200-live-route-rules.patch

Route rules of a running router can be replaced, on top of sing-box-lx
`v1.14.9-lx.54` with patches 0001 and 0100. Applied by the engine fetch script.

## What it changes

- `route/rules_live.go` (new): `ruleTable` (rules plus match counters) behind an
  atomic pointer, `loadRules`, `closeRuleTable` (closes a table once), and
  `Router.ReplaceRules`. The new rules are parsed, validated (outbound and DNS
  references must exist), and started before the swap; on error the old table
  stays in force and the new rules are closed. A rule that needs the process or
  neighbor finder is rejected if the router was not started with it.
- `route/router.go`: the rule slice is replaced by the table; `validateRules`
  takes the rules to check; `Rules()` returns the current table's rules.
  Rules are closed through one scope hook that closes the current table.
- `route/route.go`: each match (TCP, UDP, PreMatch) loads the table once and uses
  that snapshot for the whole walk, including the final-outbound counter.
- `route/reachability_lx.go`, `route/rule_hits_lx*.go`, and their tests: read
  or count against the snapshot the caller passes in.

Match counters belong to a table, so they restart at zero after a swap.
