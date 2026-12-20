## What does this PR change?

<!-- One or two sentences: what changed and why? -->

## Checklist

- [ ] evtx-core stays free of GPUI/display imports
- [ ] No stdout logging added in crates/evtx-cli/src/mcp.rs (stdout is JSON-RPC 2.0 only)
- [ ] .evtx evidence stays read-only; no network calls, telemetry or command execution added
- [ ] IOC exports stay defanged by default (raw only via --raw / "defang": false)
- [ ] Tests added or updated for new behaviour (cargo test -p evtx-core -p evtx-cli)
- [ ] Formatting and lints pass (cargo fmt --all -- --check, cargo clippy -p evtx-core -p evtx-cli --all-targets -- -D warnings)
- [ ] GPUI desktop crate still checks: cargo check -p evtx-ui
- [ ] README / SECURITY.md / CHANGELOG.md updated where relevant
