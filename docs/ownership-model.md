# Ownership & Fail-Closed Model

`routerctl` coexists with hand-managed base router configuration by separating owned records from unmanaged and dynamic records.

## Two-Step Rule: Marker-First Discovery, Then Shape Validation

Every comment-owned slice discovers candidate records by ownership marker first (`ownership.comment_prefix`, default `"managed:"`), then validates shape:

- If a `managed: fw-log-*` rule has its `action` changed away from `log` or moved to another `chain`, it stays owned and emits an explicit `Update` instead of disappearing from scope.
- If a `managed: syslog-*` rule has its `action` changed away from the declared logging action, it stays owned and emits an explicit `Update`.
- If a static `managed:` address-list entry belongs to an undeclared list or carries a non-empty `timeout`, it fails closed with exit `3`.
- If a static `managed:` DNS record has a non-`A` type, it fails closed with exit `3` instead of being silently ignored or pruned.

## Optional Sections Never Prune

Every top-level slice in `routerctl.yaml` is optional.
Omitting a section (such as `syslog`, `firewall_log_rules`, or `kid_control`) disables reconciliation for that slice and never proposes deleting live router entries.

## Collisions, Ambiguities, and Security Audits (Exit 3)

The following conditions always fail closed with exit `3` and can never be suppressed by `--ignore-uncovered`:

- Duplicate managed records sharing a durable identity key.
- Unmanaged live records colliding with a desired record key or `(chain, log-prefix)` / `(action, canonical_topics)`.
- Missing or ambiguous live DHCP server mapping for a segment interface.
- Managed static DHCP leases with `server=""`, `server="all"`, or an unknown server.
- Missing, duplicate, or disabled `before_comment` firewall log anchors.
- `kid_control.operator_audit` user/group violations (missing, disabled, expired, wrong group, wrong allowed source addresses, or any positive group policy outside the configured allowlist).
