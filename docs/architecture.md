# Architecture

`routerctl` is structured around a single-pass read-only snapshot pipeline with strongly typed, slice-specific analyzers.

## Design Principles

1. **Snapshot-first, pure analysis**: every remote command captures all allowlisted RouterOS menus once into an immutable `*snapshot.Snapshot`, then runs pure, I/O-free `Analyzer.Analyze(snap, intent)` functions in a fixed order (`clock`, `dns`, `dhcp`, `address-lists`, `syslog`, `fw-log`, `kid-control`, `coverage`).
2. **No generic schema engine**: RouterOS menus differ sharply in identity keys, dynamic-record rules, runtime fields, and chain ordering; typed Go structs and slice-specific analyzers keep invariants explicit and compiler-checked.
3. **Deterministic fingerprinting**: `plan.Assemble` hashes normalized intent plus canonical per-slice live state (excluding ephemeral RouterOS `.id` values) into a SHA-256 `PlanFingerprint`.
4. **Zero `.tfstate`**: live router state plus ownership markers are the sole runtime inputs.

## Package Layout

- `cmd/routerctl`: CLI entrypoint, flag parsing, exit-code wiring.
- `internal/config`: non-secret SSH connection profile loader.
- `internal/intent`: strict YAML/JSON desired-state loader, validator, and `/ip/pool` range math.
- `internal/normalize`: comment prefix, MAC, IPv4/CIDR, duration, topic, port, and Kid Control schedule canonicalization.
- `internal/sshros`: closed allowlist SSH transport, nonce sentinel framing, size-cap enforcement, and opt-in real-router integration test.
- `internal/snapshot`: single-pass typed snapshot capture and singleton/list JSON decoders.
- `internal/slices`: eight pure read-only analyzers and slice selection helpers.
- `internal/plan`: deterministic report assembly, `PlanFingerprint`, and exit-code precedence (`1 > 3 > 2 > 0`).
- `internal/output`: table and JSON renderers.
