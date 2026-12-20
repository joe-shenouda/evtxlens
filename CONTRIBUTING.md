# Contributing to evtxlens

Thanks for helping improve evtxlens. The project treats every `.evtx` file as read-only evidence, stays 100% offline and ships a pure-Rust core shared by the desktop viewer, the CLI and the MCP server; contributions must keep it that way.

## Development setup

```bash
cargo test -p evtx-core -p evtx-cli
cargo build --release -p evtx-cli
cargo check -p evtx-ui
cargo run --release -p evtx-ui -- ./Sysmon.evtx ./rules
```

Requires a stable Rust toolchain. On Debian/Ubuntu the GPUI desktop crate needs the Wayland/X11/Vulkan and font/audio development libraries:

```bash
sudo apt-get update && sudo apt-get install -y \
  libasound2-dev libfontconfig1-dev libfreetype-dev libwayland-dev \
  libxkbcommon-dev libxkbcommon-x11-dev libxcb1-dev libxcb-xkb-dev \
  libx11-dev libx11-xcb-dev libxrandr-dev libxi-dev libxcursor-dev \
  libxinerama-dev libvulkan-dev libegl1-mesa-dev libgl1-mesa-dev pkg-config
```

## Ground rules

- Keep `evtx-core` 100% free of GPUI/display imports; it must stay usable headlessly in CI, servers and MCP clients.
- Never log to stdout in `crates/evtx-cli/src/mcp.rs`; stdout is reserved for JSON-RPC 2.0 frames and diagnostics go to stderr.
- Treat every `.evtx` file as read-only evidence: never modify it, never execute embedded command lines and make no outbound network calls.
- Every MCP path must go through `safe_workspace_path` and stay under `--root`, including symlink-resolved paths.
- IOC exports stay defanged by default (`[.]`, `hxxp`); raw indicators require the explicit `--raw` flag or `"defang": false`.
- Add integration tests in `crates/evtx-core/tests/integration.rs` or `crates/evtx-cli/tests/mcp_cli.rs` for every new behaviour.
- New Sigma modifiers or condition features need a focused test in `sigma_supports_all_modifier_and_filters` (or a new test) and a README update.

## Quality gates

```bash
cargo fmt --all -- --check
cargo clippy -p evtx-core -p evtx-cli --all-targets -- -D warnings
cargo test -p evtx-core -p evtx-cli
cargo check -p evtx-ui
```

## Adding a Sigma rule or modifier

1. Put bundled rules in `rules/*.yml` (or `*.yaml`); field keys are EventData keys plus `EventID`, `Provider`, `Provider_Name` and `Channel`.
2. Update `crates/evtx-core/src/sigma.rs` for new modifiers and extend `rules/` with an example rule.
3. Add a representative event to `bundled_sigma_rules_match_representative_events` (plus a benign negative when the rule has filters) in `crates/evtx-core/tests/integration.rs`; `bundled_sigma_rules_all_parse_with_zero_skipped` automatically fails if any rule file is skipped. Update the README rules table and CHANGELOG.md.

## Pull requests

- Keep PRs focused and describe what changed and how you tested it.
- CI must pass on Ubuntu and Windows with the stable Rust toolchain: formatting, clippy for core/CLI, `cargo test -p evtx-core -p evtx-cli`, the release CLI build, CLI smoke check and `cargo check -p evtx-ui` (macOS GPUI is checked in a separate non-blocking workflow).
- Dependabot PRs auto-merge only for `version-update:semver-patch` updates; minor (including Cargo 0.x) and major bumps require human review.
- Report security issues privately as described in SECURITY.md rather than opening a public issue.
