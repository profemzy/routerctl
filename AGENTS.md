# AGENTS.md

Guidance for AI coding agents working in `routerctl`.

## Project Overview

- **Purpose**: Stateless, strictly read-only (v0.1) Go CLI for declarative inspection, planning, and drift detection on MikroTik RouterOS 7.13+ over key-only SSH.
- **Module**: `github.com/profemzy/routerctl` (`go.mod` targets Go `1.26.1`).
- **Dependencies**: Minimal by design—Go standard library plus `golang.org/x/crypto` and `gopkg.in/yaml.v3`. Avoid adding heavy CLI/TUI frameworks unless explicitly requested.
- **Hard v0.1 Scope Boundary**: Strictly read-only. Never add write/apply/backup/recover mutations or execute mutating RouterOS commands (v0.2 safety design is deferred in [docs/v0.2-safety-design.md](docs/v0.2-safety-design.md)).

## Build, Vet, Test & Validation Commands

```bash
# Static analysis
go vet ./...

# Full unit test suite (CI / Unix with CGO)
go test -race -v ./...
# Or without race detector (e.g., Windows without CGO/gcc)
go test -v ./...

# Run a single package or single test
go test -v ./internal/slices -run TestCleanGoldenFixtureAndDeterminism
go test -v ./cmd/routerctl -run TestCLIDriftAndPlanSliceFiltersPreserveUncoveredGating

# Build binary (Makefile injects version via -ldflags "-s -w -X main.version=$(VERSION)")
make build
# Direct Go build
go build -o bin/routerctl ./cmd/routerctl

# Validate example and fixture intents (checked in CI)
./bin/routerctl validate -f examples/minimal.yaml
./bin/routerctl validate -f examples/homelab-full.yaml
./bin/routerctl validate -f internal/testdata/sanitized/intent.yaml

# Cross-compile checks (from .github/workflows/ci.yml)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./cmd/routerctl
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./cmd/routerctl
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./cmd/routerctl
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./cmd/routerctl
```

### Opt-In Real Router Integration Test

Runs strictly read-only checks against a real RouterOS 7.13+ device or CHR (requires a `known_hosts` entry):

```bash
ROUTERCTL_INTEGRATION_HOST=<router-ip> go test -tags=integration -v ./internal/sshros
```

Optional env vars: `ROUTERCTL_INTEGRATION_PORT`, `ROUTERCTL_INTEGRATION_USER`, `ROUTERCTL_INTEGRATION_KEY_FILE`, `ROUTERCTL_INTEGRATION_KNOWN_HOSTS`.

## Repository Layout & Module Responsibilities

- `cmd/routerctl/`: CLI entry point (`main.go`), `flag.FlagSet` subcommands (`validate`, `inspect`, `plan`, `drift`, `version`), exit-code wiring, and CLI tests (`main_test.go`).
- `internal/config/`: Non-secret SSH connection profile (`ConnectionConfig`), built-in defaults (`port=22`, `user=admin`, `~/.ssh/id_ed25519`, `~/.ssh/known_hosts`, `10s` dial / `15s` command timeouts), path expansion, and strict JSON loading (`DisallowUnknownFields`).
- `internal/intent/`: Desired-state schema (`schema_version: 1`), strict YAML (`KnownFields(true)`) & JSON (`DisallowUnknownFields`) loaders, semantic validation (`Validate()`), and `/ip/pool` range math (`poolmath.go`).
- `internal/normalize/`: Canonicalization for ownership comment prefixes (`managed:` default, no double-prefixing), MACs, IPv4/CIDR prefixes, Go & RouterOS durations (`00:15:00`, `1d02:03:04`), negation-preserving logging topics (`!debug`), port lists, and Kid Control schedules (`07h-20h` -> `7h-20h`).
- `internal/sshros/`: Key-only SSH client (`Dial`, `Reader` interface), closed 17-menu allowlist (`menus.go`), `:serialize to=json options=json.no-string-conversion`, 128-bit cryptographic nonce sentinel framing (`ExtractFramedJSON`), and 4 MiB response cap (`DefaultMaxResponseBytes`) with fast session close on overflow.
- `internal/snapshot/`: Single-pass typed capture (`Capture`) of all 17 allowlisted menus into `*snapshot.Snapshot`, plus `DecodeSingleton` (handles `{...}` and `[{...}]`) and `DecodeList`.
- `internal/slices/`: Eight pure, I/O-free analyzers in deterministic order (`FixedOrder()`): `clock`, `dns`, `dhcp`, `address-lists`, `syslog`, `fw-log`, `kid-control`, `coverage`, plus `Select` and `EnsureCoverage`.
- `internal/plan/`: Report types (`Report`, `SliceResult`, `Action`, `AuditError`, `Warning`, `UncoveredItem`, `UntrackedManaged`), deterministic assembly (`Assemble`), SHA-256 `PlanFingerprint` (`FormatVersion = "v1"`), and exit-code computation (`ExitCode`).
- `internal/output/`: `table` and `json` renderers (`RenderReport`, `ParseFormat`).
- `internal/testdata/sanitized/`: Golden sanitized fixtures (`intent.yaml`, `snapshot_clean.json`) shared by `snapshot`, `slices`, and `cmd/routerctl` tests.
- `examples/`: Reference `connection.json`, `minimal.yaml`, and `homelab-full.yaml`.
- `docs/`: Design contracts ([architecture.md](docs/architecture.md), [ownership-model.md](docs/ownership-model.md), [routeros-ssh-contract.md](docs/routeros-ssh-contract.md), [v0.2-safety-design.md](docs/v0.2-safety-design.md)).

## Architecture & Core Invariants

1. **Snapshot-first, pure analysis**: Remote commands open one persistent SSH connection, capture all 17 menus once (one fresh `ssh.Session` per menu, no mid-snapshot reconnect), then execute pure `Analyzer.Analyze(snap, doc)` functions. Keep `internal/slices` completely I/O-free.
2. **Closed read-only menu allowlist**: Every RouterOS read must pass `sshros.ValidateMenu` and `BuildReadCommand`. Do not add unbounded menus (`/log`, `/ip/firewall/connection`) or sensitive menus (`/system/script`, `/system/backup`).
3. **Marker-first ownership & fail-closed audits**: Discover managed records by `ownership.comment_prefix` (default `managed:`) before validating shape so mutated rules remain owned or raise exit-3 `AuditError` rather than silently escaping scope.
4. **Optional sections & omitted nested lists never prune**: A `nil` section or `nil` nested list skips reconciliation and never proposes deletions; only an explicit empty list (`[]`) clears managed records in that scope.
5. **Deterministic reports & fingerprints**: Sort all actions, keys, and canonical state slices deterministically. Never include ephemeral RouterOS `.id` values in `CanonicalState` hashed into `PlanFingerprint` (`LiveID` is diagnostic/display only).
6. **Exit-code precedence (`1 > 3 > 2 > 0`)**:
   - `0`: Clean / success
   - `1`: Operational, validation, SSH transport, framing, or JSON decode error
   - `2`: Drift or uncovered intent (`drift`, or `plan --detailed-exitcode`)
   - `3`: Ownership collision, ambiguity, missing/disabled firewall anchor, or operator security audit failure (never suppressed by `--ignore-uncovered`)
7. **Uncovered gating under slice filters**: `drift` and `plan` call `slices.EnsureCoverage` so `--only`/`--exclude` cannot accidentally bypass uncovered-intent exit-2 gating.

## Testing Conventions & Gotchas

- **Test locations**: Unit tests live next to implementation (`*_test.go`) in `cmd/routerctl`, `internal/config`, `internal/intent`, `internal/normalize`, `internal/output`, `internal/plan`, `internal/slices`, `internal/snapshot`, and `internal/sshros`.
- **Offline CLI & SSH testing**:
  - `cmd/routerctl/main_test.go` injects a fixture `dialFunc` via `runWithDialer` backed by `internal/testdata/sanitized/*`.
  - `internal/sshros/client_test.go` runs an in-process loopback SSH server to test key auth, `known_hosts`, stderr warnings, and 4 MiB overflow handling.
- **Strict decoding**: Both `config.LoadFile` and `intent` YAML/JSON parsers reject unknown fields. Preserve backward compatibility for existing CLI flags and `-o json` field names.
- **Sanitized fixtures only**: Never commit real router IPs, private keys, or real MACs. Use RFC 5737 documentation subnets (`192.0.2.0/24`, `198.51.100.0/24`) and locally administered MACs (`02:00:00:...`).
- **Platform notes**: `Makefile` targets assume POSIX shell (`mkdir -p`, `rm -rf`, `$(shell ...)`) and `-race` requires CGO; on Windows PowerShell, invoke `go vet ./...` and `go test ./...` directly.

## Code Review Workflow

- **Mandatory Go Architect Subagent Review**: After completing any non-trivial Go implementation or refactor (and before giving a final summary), always spin up a dedicated read-only **Go Architect Reviewer** subagent (`define_subagent` with `EnableWriteTools: false` + `invoke_subagent`) to review all modified and newly added files.
- **Review Focus**: Audit for idiomatic Go, nil-safety, error handling, strict v0.1 read-only invariants, `-o json` compatibility, deterministic fingerprints, cross-platform correctness (Linux, macOS, Windows PowerShell), and test isolation/coverage.
- **Close the Loop**: Fix all Critical/Bug and valid edge-case findings, re-run `go vet ./...` and `go test ./...`, and send a follow-up check to the same reviewer subagent (`send_message`) when substantial fixes are made.
