# RouterOS SSH Transport Contract (v0.1)

`internal/sshros` enforces strict read-only guarantees over SSH against MikroTik RouterOS 7.13+:

1. **Closed Menu Allowlist**: `ValidateMenu` checks every call against 17 explicit read-only menus before opening an SSH session.
   Unbounded tables (`/log`, `/ip/firewall/connection`) and sensitive menus (`/system/script`) are excluded.
2. **Type-Preserving JSON**: every read executes:
   ```routeros
   :put "__ROUTERCTL_BEGIN_<nonce>__"; :put [:serialize to=json options=json.no-string-conversion [<menu>/print as-value]]; :put "__ROUTERCTL_END_<nonce>__"
   ```
   `options=json.no-string-conversion` preserves numeric-looking and leading-zero strings such as `"00123"` and `"1234"`.
3. **Collision-Safe Nonce Sentinels**: each menu read generates a fresh 128-bit cryptographic random hex nonce and requires exact whole-line matches with zero non-empty text outside the sentinels and valid JSON inside.
4. **Bounded Output & Fast Overflow Close**: stdout is bounded by `DefaultMaxResponseBytes` (`4 MiB`).
   When a response exceeds the cap, the session is closed immediately so an oversized remote stream cannot deadlock on SSH channel window buffering.
5. **Single Connection, Fresh Session Per Menu**: one persistent SSH connection is opened per CLI invocation using key auth (`SSH_AUTH_SOCK` + key file) and strict `known_hosts` verification, with one fresh `ssh.Session` and per-menu timeout per read and no mid-snapshot reconnect.
6. **Verified on RouterOS `7.25.3`**: `internal/sshros/integration_test.go` (`//go:build integration`) verifies all 17 allowlisted menus and a ~3.73 MiB in-memory JSON serialization stream with zero truncation.
