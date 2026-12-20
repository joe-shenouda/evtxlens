# AGENTS.md

## Build and test

- Run core + CLI tests: `cargo test -p evtx-core -p evtx-cli`
- Build the release CLI: `cargo build --release -p evtx-cli`
- Check the GPUI desktop app: `cargo check -p evtx-ui`

## Rules

- Keep `evtx-core` free of GPUI/display imports. It must stay usable in headless servers, CI, and MCP clients.
- Never log to stdout in `crates/evtx-cli/src/mcp.rs`. stdout is reserved for JSON-RPC frames; diagnostics go to stderr.
- Keep macOS GPUI checks in a separate workflow so runner queues do not block CI.
- Treat every `.evtx` file as read-only evidence: never modify it, never execute embedded command lines, and make no outbound network calls.
- Every MCP path must go through `safe_workspace_path` and stay under `--root`, including symlink-resolved paths.
- IOC exports stay defanged by default. Raw indicators require the explicit `--raw` flag or `"defang": false`.

## Platform notes

- Windows: build from an MSVC developer environment (Visual Studio Build Tools with the C++ workload and a Windows SDK).
- Linux (desktop crate only): install `libasound2-dev libfontconfig1-dev libwayland-dev libxkbcommon-dev libxkbcommon-x11-dev libxcb1-dev libx11-dev libvulkan-dev libegl1-mesa-dev libgl1-mesa-dev` before checking `evtx-ui`.
