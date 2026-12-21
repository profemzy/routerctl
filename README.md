# routerctl

`routerctl` is a narrow, stateless, strictly read-only (v0.1) Go CLI for declarative inspection, planning, and drift detection on MikroTik RouterOS 7.13+ over key-only SSH.

It is built for operators who keep RouterOS API (`8728`/`8729`) and HTTPS REST (`www-ssl`) disabled, manage their routers strictly over SSH with keys, coexist with hand-maintained base configuration, and want deterministic drift plans without a `.tfstate` file.

## Why `routerctl`?

- **SSH-only, zero extra RouterOS services**: connects over standard key-authenticated SSH with strict `known_hosts` verification and RouterOS 7.13+ `:serialize to=json options=json.no-string-conversion`.
- **Stateless coexistence**: keeps no `.tfstate` file, never imports live router config into desired state automatically, and leaves unmanaged base configuration and dynamic rules untouched.
- **Fail-closed ownership**: discovers owned records by ownership marker first (`managed:` by default, configurable) before validating shape, so a mutated rule action, chain, address list, or DNS type never silently escapes ownership.
- **Anchor-aware firewall log positioning**: validates unique, enabled, non-dynamic same-chain anchors and ignores `dynamic=true` rules (such as fasttrack or hotspot jumps) when computing rule order.
- **Runtime-aware**: ignores RouterOS runtime counters and active Kid Control pause states (`paused=true`) while catching misconfigurations (`disabled=true`, drift, collisions, or excess operator privileges).

## Requirements

- Go `1.26+` (for building from source) or a prebuilt release binary.
- MikroTik RouterOS `7.13+` (verified on `7.25.3`) with SSH enabled and key authentication configured.
- The target router's SSH host key present in `~/.ssh/known_hosts` (strict host-key checking is mandatory).

## Installation

### From a GitHub Release

Download the archive for your OS/architecture from the [Releases](https://github.com/profemzy/routerctl/releases) page and verify its SHA-256 checksum against `SHA256SUMS`.
`SHA256SUMS` verifies the integrity of the published GitHub Release artifact rather than guaranteeing a bit-identical local rebuild across different toolchains.

### Via `go install`

```bash
go install github.com/profemzy/routerctl/cmd/routerctl@v0.1.2
```

### From Source

```bash
git clone https://github.com/profemzy/routerctl.git
cd routerctl
make build
./bin/routerctl version
```

## Quickstart

1. Write a desired-state intent file (YAML or JSON).
   Start with [examples/minimal.yaml](examples/minimal.yaml) or [examples/homelab-full.yaml](examples/homelab-full.yaml).
2. Validate the intent offline:

```bash
routerctl validate -f routerctl.yaml
```

3. Inspect live router state against your intent (strictly read-only; `-f` is optional for live inventory):

```bash
routerctl inspect -f routerctl.yaml --host 192.0.2.1 --user admin
# Or live inventory only without an intent file:
routerctl inspect --host 192.0.2.1
```

4. Generate a deterministic plan (optionally saving structured JSON):

```bash
routerctl plan -f routerctl.yaml --host 192.0.2.1 --detailed-exitcode --out plan.json
```

5. Run drift detection in CI or scheduled jobs (including piping generated intent via stdin):

```bash
routerctl drift -f routerctl.yaml --host 192.0.2.1
# Pipe YAML or JSON intent directly from stdin without temporary files:
python scripts/routerctl_intent.py | routerctl drift -f -
```

## Commands & Flags

| Command | Description |
| --- | --- |
| `routerctl validate` | Offline schema and semantic validation of a YAML or JSON intent file (or `-` for stdin). |
| `routerctl inspect` | Captures one read-only snapshot from RouterOS and prints live router inventory, ownership counts, and derived DHCP server mappings (works with or without `-f`). |
| `routerctl plan` | Computes a deterministic diff and SHA-256 `PlanFingerprint` across all configured slices; supports `--detailed-exitcode` and `--out <file>`. |
| `routerctl drift` | Runs concise drift detection and exits `2` if any planned action or uncovered intent exists (unless `--ignore-uncovered` is passed). |
| `routerctl version` | Prints the binary version (including Go module build info fallback), Go runtime version, and plan format version. |
| `routerctl help [subcommand]` | Prints usage and exits `0` (same as `--help` / `-h` on root or any subcommand). |

### Common Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-f`, `--intent`, `--file` | `routerctl.yaml` | Path to desired-state YAML or JSON intent file, or `-` to read from `stdin` (optional on `inspect`). |
| `-c`, `--config` | _(auto-discovered)_ | Path to optional JSON connection config (auto-discovers `./.routerctl.json`, then `~/.config/routerctl/config.json`). |
| `--host` | _(required for remote)_ | RouterOS SSH host or IP. |
| `--port` | `22` | RouterOS SSH port. |
| `--user` | `admin` | RouterOS SSH username. |
| `--key-file` | `~/.ssh/id_ed25519` | SSH private key file (combined with `SSH_AUTH_SOCK` signers when available). |
| `--known-hosts` | `~/.ssh/known_hosts` | Strict SSH `known_hosts` file. |
| `--timeout` | `15s` | Per-menu SSH command timeout. |
| `-o`, `--format` | `table` | Output format: `table` or `json`. |
| `-v`, `--verbose` | `false` | (`inspect` / `plan` / `drift`) Show expanded `table` details: `DIGEST` column, full DHCP mappings on clean `drift`, and expanded advisory/uncovered lists. |
| `--no-color` | `false` | (`inspect` / `plan` / `drift`) Disable ANSI status highlighting in `table` output (also disabled automatically for non-TTY stdout or when `NO_COLOR` is set). |
| `--only` | _(all slices)_ | Comma-separated or repeated slice names to include (`clock`, `dns`, `dhcp`, `address-lists`, `syslog`, `fw-log`, `kid-control`, `coverage`). |
| `--exclude` | _(none)_ | Comma-separated or repeated slice names to exclude. |
| `--detailed-exitcode` | `false` | (`plan` only) Return exit `2` when planned actions or uncovered intent exist. |
| `--out` | _(none)_ | (`plan` only) Write the structured JSON report to a local file (mode `0600`). |
| `--ignore-uncovered` | `false` | (`plan` / `drift`) Suppress uncovered intent from triggering exit `2`; never suppresses exit `3` audit errors or real drift. |

### Configuration Precedence, Environment Variables & JSON Schema

Settings resolve with strict precedence: **CLI flags > environment variables > config file > built-in defaults**.

When `-c`/`--config` and `ROUTERCTL_CONFIG` are unset, `routerctl` automatically checks `./.routerctl.json` and then `~/.config/routerctl/config.json` (skipping silently if neither exists).

| Environment Variable | Equivalent Flag / Config Key |
| --- | --- |
| `ROUTERCTL_CONFIG` | `-c`, `--config` |
| `ROUTERCTL_INTENT` | `-f`, `--intent` / `intent` (supports `-` for stdin) |
| `ROUTERCTL_HOST` | `--host` / `host` |
| `ROUTERCTL_USER` | `--user` / `user` |
| `ROUTERCTL_PORT` | `--port` / `port` |
| `ROUTERCTL_KEY_FILE` | `--key-file` / `key_file` |
| `ROUTERCTL_KNOWN_HOSTS` | `--known-hosts` / `known_hosts` |
| `ROUTERCTL_TIMEOUT` | `--timeout` / `command_timeout` |
| `NO_COLOR` | `--no-color` (disables ANSI colors when non-empty) |

Supported JSON config keys (see [examples/connection.json](examples/connection.json); unknown keys are rejected):

```json
{
  "host": "192.0.2.1",
  "port": 22,
  "user": "admin",
  "key_file": "~/.ssh/id_ed25519",
  "known_hosts": "~/.ssh/known_hosts",
  "intent": "./routerctl.yaml",
  "dial_timeout": "10s",
  "command_timeout": "15s"
}
```

## Exit Codes

Exit codes follow strict precedence: **`1` > `3` > `2` > `0`**.

| Code | Meaning |
| --- | --- |
| `0` | Clean / success. |
| `1` | Operational, validation, SSH transport, timeout, size-cap, sentinel, or JSON decode error. |
| `2` | Drift or uncovered intent detected (`drift`, or `plan --detailed-exitcode`). |
| `3` | Fail-closed ownership collision, ambiguity, missing/disabled firewall anchor, or operator security audit failure. |

Note: `--only` and `--exclude` on `drift` and `plan` always retain global `coverage` checks so slice filtering cannot accidentally suppress uncovered-intent exit-2 gating.

## Supported Slices (v0.1)

Every slice section in the intent file is optional.
Omitting a top-level section or an optional nested list (such as `dns.static_records`, `dhcp.segments[].reservations`, `address_lists[].entries`, `syslog.rules`, `firewall_log_rules.rules`, or `kid_control.devices`) skips reconciling that list and never proposes deleting live router records.
Pass an explicit empty list (`[]`) only when you intend to clear all managed records in that scope.

| Slice | RouterOS Menus Read | Notes |
| --- | --- | --- |
| `clock` | `/system/clock` | Diffs `time-zone-name` and `time-zone-autodetect`; ignores runtime `date`, `time`, `dst-active`. |
| `dns` | `/ip/dns`, `/ip/dns/static` | Diffs upstream `servers` and `type=A` static records under `ownership.comment_prefix`; non-`A` managed records fail closed (`exit 3`). |
| `dhcp` | `/ip/dhcp-server`, `/ip/pool`, `/ip/dhcp-server/lease` | Dynamically derives DHCP server and pool by segment `interface` (or optional explicit `server`); supports the same MAC across multiple DHCP servers; warns on live `/ip/pool` overlaps. |
| `address-lists` | `/ip/firewall/address-list` | Supports one or more declared lists; marker-first discovery catches managed entries on undeclared lists or with non-empty `timeout` (`exit 3`). |
| `syslog` | `/system/logging/action`, `/system/logging`, `/system/scheduler` | Diffs remote logging action, logging rules (negation-preserving canonical topics), and optional heartbeat scheduler. |
| `fw-log` | `/ip/firewall/filter` | Structured matchers only (`protocol`, `in_interface_list`, `out_interface_list`, `dst_port`, `limit`); validates unique enabled non-dynamic same-chain anchors; reports other managed rules as advisory `untracked_managed`. |
| `kid-control` | `/ip/kid-control`, `/ip/kid-control/device`, `/user`, `/user/group` | Diffs profile schedule and static device entries keyed by MAC; ignores runtime pause state; optional `operator_audit` checks least-privilege user address and positive policy allowlist (`read`, `ssh`, `test` by default). |
| `coverage` | _(intent only)_ | Surfaces `declared_uncovered` items and optional informational `metadata`. |

## Testing

Run unit tests and race detector offline:

```bash
make test
make validate-examples
```

Run the opt-in read-only integration test against a real RouterOS 7.13+ router or CHR (performs zero writes):

```bash
ROUTERCTL_INTEGRATION_HOST=192.0.2.1 make integration
```

## Documentation

- [Architecture](docs/architecture.md)
- [Ownership & Fail-Closed Model](docs/ownership-model.md)
- [RouterOS SSH Transport Contract](docs/routeros-ssh-contract.md)
- [Deferred v0.2 Safety Design (`backup`, `apply`, `recover`)](docs/v0.2-safety-design.md)

## Roadmap

- **v0.1 (current)**: strictly read-only `validate`, `inspect`, `plan`, `drift`, `version` over SSH.
- **v0.2 (planned)**: guarded `backup`, `apply`, and `recover` with management-path pre-flight checks, honest deadman timeout budgeting, live `.id` re-resolution, and MikroTik CHR restore verification.

## License

[MIT](LICENSE)
