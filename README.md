<div align="center">

# evtxlens

**Windows Event Viewer rebuilt natively in Rust + GPUI — with a read-only DFIR CLI, Sigma matcher, process-tree builder, IOC defanger and workspace-confined MCP server.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/joe-shenouda/evtxlens/actions/workflows/ci.yml/badge.svg)](https://github.com/joe-shenouda/evtxlens/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/joe-shenouda/evtxlens/badge)](https://securityscorecards.dev/viewer/?uri=github.com/joe-shenouda/evtxlens)
[![Rust stable](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org/)
[![Zero network](https://img.shields.io/badge/network%20calls-0-brightgreen.svg)](#security-model)

![evtxlens CLI demo: summary, query, tree, sigma hits and defanged IOCs](docs/assets/demo.gif)

</div>

---

Windows Event Viewer rebuilt natively in **Rust + GPUI**, with a headless DFIR CLI, Sigma YAML detection, process-tree reconstruction, IOC defanging, and a workspace-confined stdio MCP server.

evtxlens opens `.evtx` evidence files strictly read-only and parses them with the pure-Rust [`evtx`](https://crates.io/crates/evtx) crate (0.8, multi-threaded). The same `evtx-core` engine powers both the desktop viewer and the headless CLI / MCP server.

![evtxlens desktop client showing a WMIC timeline with a Sigma HIGH badge](docs/screenshot.png)

## Highlights

- **Native desktop viewer (`evtxlens-ui`)**: GPU-rendered GPUI 0.3 window with DFIR preset sidebar, severity-coloured timeline, per-event Sigma alert badges, Sigma hit counter, keyboard navigation, and an EventData inspector.
- **Headless CLI (`evtxlens`)**: `summary`, `query`, `tree`, `sigma`, `iocs`, and `mcp` commands with JSON output for scripting.
- **DFIR presets**: All events, Critical & Error, Sysmon core (1/3/11/22), Logons (4624/4625/4648/4672), Process creation (1/4688), Persistence (7045/4697/4698/4720/1102).
- **Process trees**: links Sysmon ID 1 events by ProcessGuid and Security 4688 events by NewProcessId/creator ProcessId.
- **Sigma matcher**: local YAML rules with exact, `|contains`, `|startswith`, `|endswith`, `|all`, and `and not filter*` support.
- **IOC export**: external IPv4s, DNS queries/domains, URLs, and SHA-256 hashes, defanged by default (`[.]`, `hxxp`).
- **Read-only MCP server**: six JSON-RPC 2.0 tools over stdio, with every path canonicalized and confined to `--root`.
- **Zero network, zero telemetry, zero execution**: evidence is only read and parsed.

## Workspace

| Crate | Binary / library | Responsibility | Display dependencies |
| :--- | :--- | :--- | :--- |
| `crates/evtx-core` | `evtx-core` library | .evtx reader/normalizer, presets, process tree, Sigma matcher, IOC extractor | None |
| `crates/evtx-cli` | `evtxlens` | CLI subcommands + stdio MCP server | None |
| `crates/evtx-ui` | `evtxlens-ui` | Native GPUI desktop Event Viewer | DirectX 11 / Metal / Vulkan via GPUI 0.3 |

```text
evtxlens/
├── Cargo.toml
├── AGENTS.md / CONTRIBUTING.md / CHANGELOG.md / SECURITY.md / LICENSE / README.md
├── .github/
│   ├── workflows/{ci,macos-gpui,release,dependabot-auto-merge,scorecard}.yml
│   ├── dependabot.yml
│   ├── CODEOWNERS
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── ISSUE_TEMPLATE/
├── rules/{suspicious_powershell.yml, wmic_remote_xsl.yml}
├── docs/screenshot.png
├── docs/assets/demo.gif
└── crates/
    ├── evtx-core/
    │   ├── src/{lib.rs, model.rs, reader.rs, analysis.rs, sigma.rs}
    │   └── tests/integration.rs
    ├── evtx-cli/
    │   ├── src/{main.rs, mcp.rs}
    │   └── tests/mcp_cli.rs
    └── evtx-ui/
        └── src/main.rs
```

## Prerequisites

- **Rust stable** (edition 2021). Install via [rustup](https://rustup.rs/).
- **Windows builds**: Visual Studio Build Tools with the **Desktop development with C++** workload and a **Windows SDK** (for `link.exe` and import libraries such as `kernel32.lib`). Run `cargo` from a Developer PowerShell / `vcvars64.bat` environment if the MSVC tools are not on `PATH`.
- **Linux desktop build** (the CLI/core need no display libraries):
  ```bash
  sudo apt-get install -y libasound2-dev libfontconfig1-dev libfreetype-dev libwayland-dev \
    libxkbcommon-dev libxkbcommon-x11-dev libxcb1-dev libxcb-xkb-dev libx11-dev \
    libx11-xcb-dev libxrandr-dev libxi-dev libxcursor-dev libxinerama-dev \
    libvulkan-dev libegl1-mesa-dev libgl1-mesa-dev pkg-config
  ```
- **macOS**: Xcode command-line tools.

## Build, test, and run

```bash
# Core + CLI tests, then build the release CLI
cargo test -p evtx-core -p evtx-cli
cargo build --release -p evtx-cli

# Desktop app: compile-check or build
cargo check -p evtx-ui
cargo build --release -p evtx-ui

# Run the desktop client (file path, then rules directory)
cargo run --release -p evtx-ui -- ./Sysmon.evtx ./rules
```

On Windows the binaries are `target\release\evtxlens.exe` and `target\release\evtxlens-ui.exe`; on Unix drop the `.exe`.

Quality gates used by this repository:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p evtx-core -p evtx-cli
```

## CLI usage

Run `evtxlens --help` or `evtxlens <command> --help`. The examples below use the Unix release path; on Windows use `.\target\release\evtxlens.exe`.

```bash
evtxlens summary ./Security.evtx
evtxlens summary ./Security.evtx --json
evtxlens query ./Sysmon.evtx --preset sysmon --limit 25
evtxlens query ./Security.evtx --event-id 4625 --text "admin" --json
evtxlens tree ./Sysmon.evtx
evtxlens tree ./Sysmon.evtx --json
evtxlens sigma ./Sysmon.evtx --rules ./rules
evtxlens sigma ./Sysmon.evtx --rules ./rules --json
evtxlens iocs ./Sysmon.evtx
evtxlens iocs ./Sysmon.evtx --raw
evtxlens mcp --root .
```

| Command | Key flags | Output / exit code |
| :--- | :--- | :--- |
| `summary <path>` | `--json` | Parse latency, time window, severity counts, top Event IDs, providers, users. Exit 0. |
| `query <path>` | `--preset all\|high\|sysmon\|logons\|process\|persistence`, `--event-id <u32>`, `--text <substring>`, `--limit <n>` (default 50), `--json` | Severity-first event list (CRITICAL → VERBOSE, newest first). Exit 0. |
| `tree <path>` | `--json` | Indented process forest or JSON `ProcessNode[]`. Exit 0. |
| `sigma <path>` | `--rules <dir>` (default `rules`), `--json` | Loaded rule count and Sigma hits. Exit **1 when hits are found**, 0 when clean, 2 on error. |
| `iocs <path>` | `--raw` | JSON IOC export, defanged unless `--raw`. Exit 0. |
| `mcp` | `--root <dir>` (default `.`) | Read-only JSON-RPC 2.0 server on stdin/stdout. |

`--root` is a global option and can be written before or after the subcommand:
`evtxlens mcp --root .` and `evtxlens --root . mcp` are equivalent.

### Example output

```text
$ evtxlens summary ./Sysmon.evtx
evtxlens summary | ./Sysmon.evtx | 20 events parsed in 3 ms
  Window   : 2017-12-26T13:10:29.136879Z -> 2017-12-26T13:11:21.712169Z
  Severity : {"INFO": 20}
  Top IDs  : [(1, 16), (10, 4)]

$ evtxlens query ./Sysmon.evtx --preset sysmon --limit 2
[INFO    ] 2017-12-26T13:11:21.712169Z ID:1     ProcessCreate: C:\Program Files\Windows Defender\MpCmdRun.exe | cmd=...

$ evtxlens iocs ./Sysmon.evtx
{
  "total": 3,
  "ipv4": [],
  "domains": [],
  "urls": [],
  "sha256": ["7572813a..."]
}
```

### Process-tree rules

- **Sysmon ID 1**: node key is `ProcessGuid`; parent key is `ParentProcessGuid`. `Image`, `CommandLine`, `ProcessId`, and `ParentProcessId` populate the node; the user comes from the `User` field.
- **Security ID 4688**: node key is `<Computer>:<NewProcessId>`; parent key is `<Computer>:<ProcessId>` (the creator process, or `ParentProcessId` when present). `NewProcessName` supplies the image.
- A node whose parent is missing is kept as a root, so orphans are never dropped. Events are already chronological, so sibling order follows log order.

### IOC extraction details

- IPv4 candidates are validated with `std::net::Ipv4Addr` and filtered to external addresses: RFC 1918, loopback, `0.0.0.0/8`, link-local `169.254.0.0/16`, and multicast are excluded.
- Domains come from `QueryName` and from domain-shaped tokens ending in a known TLD set (`com, net, org, io, co, xyz, top, ru, cn, info, biz, invalid, test`).
- URLs are trimmed of trailing `.`, `,`, `;`, and `)`.
- SHA-256 candidates are 64 hex characters and are normalised to lowercase.
- Defanging rewrites `http://` → `hxxp://`, `https://` → `hxxps://`, and every `.` → `[.]`. All categories are deduplicated and sorted.

## Sigma rules

Rules live in `rules/` and are loaded recursively from `*.yml` / `*.yaml`. Bundled rules: [`rules/suspicious_powershell.yml`](rules/suspicious_powershell.yml) (encoded PowerShell execution) and [`rules/wmic_remote_xsl.yml`](rules/wmic_remote_xsl.yml) (WMIC fetching a remote XSL stylesheet over HTTP/S, matching above).

Supported in v0.1.0:

- Field keys: any EventData key (case-insensitive), plus `EventID`, `Provider`, `Provider_Name`, and `Channel`.
- Modifiers: `|contains`, `|startswith`, `|endswith`, `|all`; value lists are ORed by default and ANDed with `|all`.
- Conditions: selection blocks named `filter*` are excluded when the condition contains `not filter` (for example `condition: selection and not filter`). Otherwise any non-filter selection block matching counts as a hit.
- Matching is ASCII case-insensitive. Missing fields never match.

Not yet implemented (see Roadmap): `|re`, full boolean expressions such as `1 of selection*`, selection lists as OR/AND groups, aggregation, and rule enrichment fields.

Minimal rule example:

```yaml
title: WMIC Remote XSL Execution
id: 7f5d7ea5-0f2f-4d38-8f1a-6b2f1a9c0001
level: high
detection:
  selection:
    Image|endswith: '\WMIC.exe'
    CommandLine|contains|all:
      - '/format:'
      - 'http'
  condition: selection
```

## MCP server

`evtxlens mcp --root <case-dir>` speaks newline-delimited JSON-RPC 2.0 over stdio. It implements `initialize`, `notifications/initialized` (no response), `tools/list`, and `tools/call`. stdout carries **only** JSON-RPC frames; diagnostics go to stderr. A UTF-8 BOM on the first piped frame (Windows PowerShell) is tolerated.

### Client configuration

Example Claude Desktop / Codex-style stdio server entry:

```json
{
  "mcpServers": {
    "evtxlens": {
      "command": "/absolute/path/to/evtxlens",
      "args": ["mcp", "--root", "/absolute/path/to/case-directory"]
    }
  }
}
```

### Tools

| Tool | Arguments | Result |
| :--- | :--- | :--- |
| `list_evtx_files` | none | `{ "count": n, "files": [...] }` — all `.evtx` files under the root, skipping `.git`, `target`, `node_modules`. |
| `summarize_evtx` | `path` | `EvtxSummary` (event count, parse ms, window, severity counts, top IDs/providers/users). |
| `query_events` | `path`, optional `preset`, `event_id`, `query`, `limit` (default 50) | `{ "matched": n, "events": [...] }` — `matched` is the number of events returned after `limit`. |
| `build_process_tree` | `path` | `{ "roots": n, "tree": [...] }`. |
| `run_sigma_rules` | `path`, optional `rules_dir` (default `rules`) | `{ "rules_loaded": n, "hits_count": n, "hits": [...] }`. The rules directory must exist inside the root. |
| `export_iocs` | `path`, optional `defang` (default `true`) | `IocExport` (`total`, `ipv4`, `domains`, `urls`, `sha256`). |

Every `tools/call` result contains both a pretty-printed `content[0].text` string and the same payload in `structuredContent`. Errors are returned as JSON-RPC errors with code `-32602`.

### Workspace confinement

`safe_workspace_path` canonicalizes the workspace root and every requested path, then requires `canonical.starts_with(root)` before opening it. This rejects `../` traversal, absolute paths outside the root, and symlinks resolving outside the root. Missing paths and paths escaping the root return an error; they are never opened.

Test it manually (bash / Git Bash; PowerShell works too after BOM handling):

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n' | ./target/release/evtxlens mcp --root .
```

```powershell
'{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | .\target\release\evtxlens.exe mcp --root .
```

## Desktop client

`evtxlens-ui [file.evtx] [rules-dir]` defaults to `Security.evtx` and `rules`.

- **Sidebar**: six DFIR presets with one-click switching, plus live Sigma hit count (green when 0, red otherwise).
- **Top bar**: file path, visible/total event counts, parse time, and navigation hints.
- **Timeline**: severity-first rows with severity colours, Event ID, timestamp, and one-line DFIR summary. Rows matched by Sigma rules show a coloured badge (`SIGMA HIGH`, `SIGMA MEDIUM`, etc.; `SIGMA xN` when several rules hit the same record, coloured by the highest severity). The viewport row count adapts to the window height so the inspector always stays visible.
- **Inspector**: selected record metadata and the first 10 flattened EventData fields.
- **Keys**: `Up` / `Down` move one row, `PageUp` / `PageDown` move one viewport, `Ctrl+Q` (or `Cmd+Q`) quits.
- **Loading**: binary parsing and Sigma matching run on GPUI's background executor, so the window appears immediately with a loading message.

On Linux, the `gpui_platform` Wayland and X11 backends are enabled so the app runs on native Wayland and X11 sessions. macOS builds use the Metal backend through `gpui_platform`.

## Security model

See [SECURITY.md](SECURITY.md) for reporting and full details.

- **Read-only evidence**: `.evtx` files are opened for reading only and never modified.
- **Offline**: no outbound network calls, no telemetry, no update checks.
- **No execution**: command lines from logs are only displayed or exported as text.
- **Defanged by default**: IOCs use `[.]` and `hxxp` unless raw output is explicitly requested.
- **Workspace jail**: the MCP server rejects any path that resolves outside `--root`.
- **Clean stdout**: the MCP server never logs to stdout.

## Measured snapshot (v0.1.0, this build)

Measured locally on Windows 11 x64, release profile (`lto = true`, `codegen-units = 1`, `strip = true`), using public sample logs from [omerbenamram/evtx](https://github.com/omerbenamram/evtx/tree/master/samples) and [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES):

| Item | Result |
| :--- | :--- |
| Release CLI binary size | **3.10 MiB** (3,255,296 bytes; budget < 15 MB) |
| 12.6 MB Security log (14,621 events) | **261–262 ms** warm, 335 ms first run (in-process parse), ~310 ms wall-clock warm |
| 68 KB Sysmon sample (20 events) | 3 ms parse, 16 Sysmon-core events, 4 CallTrace events, 3 SHA-256 IOCs |
| Attack sample with network indicators (8 events) | IOCs: 2 external IPv4s, 2 domains, 1 URL (defanged and `--raw`), 4 SHA-256 hashes; Sigma rule test produced 1 HIGH hit on a WMIC remote XSL event |
| MCP stdio smoke test | `initialize`, `tools/list`, all 6 tools, workspace-escape rejection, unknown tool/method errors, BOM frame |
| UI: real Sysmon sample | Timeline loaded, preset click filtered 20 → 16 events, row click updated inspector to Record #19 / Event ID 10, Sigma hits 0 |
| UI: real WMIC sample with both bundled rules | 8 events loaded, 1 Sigma hit; the WMIC ProcessCreate row shows the red `SIGMA HIGH` badge and the sidebar shows red `Sigma Hits: 1` (screenshot above) |
| UI window ready (process start to window handle) | **~114–118 ms** on this machine (includes process creation; the < 80 ms handbook target was not confirmed by this wall-clock measurement) |
| Release UI binary / working set after load | 10.71 MiB / ~62 MB |

The 12.6 MB measurement is a real binary log, not a synthetic benchmark. Multi-gigabyte logs are the target of the v0.2 streaming work and have not been benchmarked here.

## Testing

```bash
cargo test -p evtx-core -p evtx-cli
```

- `crates/evtx-core/tests/integration.rs` (6 tests): normalization, summary, presets, severity-first filtering, Sigma modifiers/filters, Sysmon and 4688 process trees, orphans, IOC extraction/defanging/raw filtering, and `.evtx` discovery.
- `crates/evtx-cli/tests/mcp_cli.rs` (3 tests): MCP initialize/tools/list/six-tool schema, workspace confinement for relative and absolute escapes, malformed frames on stderr only, BOM-prefixed frame handling, CLI help, and error exit codes.

GitHub Actions (`.github/workflows/ci.yml`) runs:

- **core-and-cli** on Ubuntu and Windows: `cargo fmt --all -- --check`, `cargo clippy -p evtx-core -p evtx-cli --all-targets -- -D warnings`, `cargo test -p evtx-core -p evtx-cli`, the release CLI build and a CLI entrypoint smoke check (`--version`, `--help`).
- **gpui-desktop-check** on Ubuntu and Windows: `cargo check -p evtx-ui` with the Linux desktop libraries installed.
- **ci-ok**: aggregate gate that turns green only when both job groups pass.

macOS GPUI checks run in a separate non-blocking `macos-gpui.yml` workflow (see [AGENTS.md](AGENTS.md)); core and CLI tests also passed the initial macOS matrix run, but macOS is intentionally left out of the blocking matrix so runner queues cannot stall `ci-ok`. A release workflow (`release.yml`, tags `v*` or manual dispatch) attaches prebuilt Linux, macOS and Windows archives with the CLI, desktop app and bundled rules to GitHub releases.

## Roadmap

1. **v0.2.0 — Streaming chunk-indexed loading**: mmap 64 KB EVTX chunks, decode only visible rows plus a background index, flat memory for 4 GB logs.
2. **v0.3.0 — Full Sigma boolean engine + rule pack**: `1 of selection*`, `|re`, complex conditions, and 40+ curated Windows/Sysmon rules.
3. **v0.4.0 — Interactive search, process-tree tab, export**: live search input, indented process-tree view, one-click IOC/timeline export from the UI.
4. **v0.5.0 — Live local Windows channels + installers**: optional read-only tailing of `%SystemRoot%\System32\winevt\Logs\*.evtx` and signed release archives.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, quality gates, ground rules and the pull-request checklist. Release history lives in [CHANGELOG.md](CHANGELOG.md), and questions or ideas are welcome in [Discussions](https://github.com/joe-shenouda/evtxlens/discussions).

## License

MIT © 2026 Joe Shenouda. See [LICENSE](LICENSE).
