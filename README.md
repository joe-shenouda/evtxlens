<div align="center">

# evtxlens

**Windows Event Viewer rebuilt natively in Rust + GPUI — with a read-only DFIR CLI, Sigma matcher, process-tree builder, IOC defanger and workspace-confined MCP server.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/joe-shenouda/evtxlens/actions/workflows/ci.yml/badge.svg)](https://github.com/joe-shenouda/evtxlens/actions/workflows/ci.yml)
[![M8ven Score](https://m8ven.ai/badge/mcp/joe-shenouda/evtxlens)](https://m8ven.ai/mcp/joe-shenouda/evtxlens?s=readme)
[![evtxlens MCP server](https://mcprush.com/badge/evtxlens-mcp/compact.svg)](https://mcprush.com/to/evtxlens-mcp?ref=badge)
[![Privacy policy](https://img.shields.io/badge/privacy-policy-0d8f7d.svg)](PRIVACY.md)
[![OpenSSF Scorecard](https://raw.githubusercontent.com/joe-shenouda/joe-shenouda/main/assets/badges/scorecard-evtxlens.svg)](https://securityscorecards.dev/viewer/?uri=github.com/joe-shenouda/evtxlens)
[![Rust stable](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org/)
[![Zero network](https://img.shields.io/badge/network%20calls-0-brightgreen.svg)](#security-model)

</div>

<p align="center"><a href="https://www.shenouda.nl/evtxlens/"><strong>Project page: www.shenouda.nl/evtxlens &rarr;</strong></a></p>

<p align="center">
  <img src="docs/screenshot.png" alt="evtxlens-ui on a 31.5 MB Security log: Persistence preset with SIGMA MEDIUM and SIGMA CRITICAL badges and Sigma Hits: 2" width="920">
</p>
<p align="center"><sub><b>evtxlens-ui</b> on a 31.5 MB Security log (Persistence preset): 14 bundled Sigma rules, 2 hits surfaced as per-event badges.</sub></p>

---

Windows Event Viewer rebuilt natively in **Rust + GPUI**, with a headless DFIR CLI, Sigma YAML detection, process-tree reconstruction, IOC defanging, and a workspace-confined stdio MCP server.

evtxlens opens `.evtx` evidence files strictly read-only and parses them with the pure-Rust [`evtx`](https://crates.io/crates/evtx) crate (0.8, multi-threaded). The same `evtx-core` engine powers both the desktop viewer and the headless CLI / MCP server.

<p align="center">
  <img src="docs/assets/demo.gif" alt="evtxlens CLI demo: summary, query, tree, sigma hits and defanged IOCs" width="760">
</p>
<p align="center"><sub><b>CLI demo:</b> summary, query, tree, Sigma hits and defanged IOC export.</sub></p>

### Download for Windows (installer)

Download the Windows installer evtxlens-setup-v0.2.1.exe from [Releases](https://github.com/joe-shenouda/evtxlens/releases/latest) and run it: it installs evtxlens-ui.exe, evtxlens.exe and the bundled rules/ folder, with Start Menu and optional desktop shortcuts. The evtxlens-...-windows-msvc.zip / .tar.gz archives remain available for portable use. Installers are unsigned while code-signing certificate secrets are not configured, so Windows SmartScreen may show an "Unknown publisher" warning; verify the SHA-256 against the release checksums. The installer is built from the tagged Windows release archive with Inno Setup.

### Benchmarks at a glance (v0.1.1 binaries)

| Log | evtxlens CLI | Windows Event Viewer | Speed-up |
| :--- | ---: | ---: | ---: |
| 20.0 MiB Security log (20,708 events) | **0.33 s** · 68.8 MB peak | 9.81 s · 69.4 MB peak | **29.7×** |
| 30.1 MiB Security log (62,031 events) | **0.78 s** · 119.2 MB peak | 9.47 s · 69.3 MB peak | **12.1×** |
| 180.0 MiB Security stress log (372,186 events) | **4.70 s** · 651.4 MB peak | 10.19 s · 69.5 MB peak | **2.2×** |

<sub>Medians on Windows 11 Pro, Core i7-9700K, 15.9 GB RAM. The 180.0 MiB log is a 6× renumbered extended corpus. [Full methodology, Sigma timings, UI memory and RAM trade-offs ↓](#benchmarks-measured-on-this-machine-v011-binaries)</sub>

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
├── rules/ (14 bundled Sigma rules; see Sigma rules below)
├── docs/screenshot.png
├── docs/screenshot-severities.png
├── docs/shenouda-page/index.html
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
| `query <path>` | `--preset all\|high\|sysmon\|logons\|process\|persistence`, `--event-id <u32>`, `--text <substring>`, `--severity <critical|error|warning|info|verbose>`, `--limit <n>` (default 50), `--json` | Severity-first event list (CRITICAL → VERBOSE, newest first). Exit 0. |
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

Rules live in `rules/` and are loaded recursively from `*.yml` / `*.yaml`. **14 rules ship since v0.1.1**, all using only the matchers currently implemented by `evtx-core` (exact, `|contains`, `|startswith`, `|endswith`, `|all`, and `and not filter`). `bundled_sigma_rules_all_parse_with_zero_skipped` asserts every bundled YAML file parses with zero skipped; `bundled_sigma_rules_match_representative_events` checks each rule against a synthetic true-positive and confirms benign PowerShell and loopback RDP do not hit.

| Rule file | Level | Category | Detects |
| :--- | :--- | :--- | :--- |
| [`audit_log_cleared.yml`](rules/audit_log_cleared.yml) | critical | Execution & Defense Evasion | Security 1102 or System 104 event log cleared. |
| [`shadow_copy_deletion.yml`](rules/shadow_copy_deletion.yml) | critical | Execution & Defense Evasion | `vssadmin delete shadows`, `wmic shadowcopy delete`, or `bcdedit /set recoveryenabled no`. |
| [`lolbin_download.yml`](rules/lolbin_download.yml) | high | Execution & Defense Evasion | `certutil -urlcache`/`-verifyctl` or `bitsadmin /transfer`/`/addfile` downloads. |
| [`wmi_process_spawn.yml`](rules/wmi_process_spawn.yml) | high | Execution & Defense Evasion | `WmiPrvSE.exe` spawning `cmd`, PowerShell, `pwsh`, or `mshta`. |
| [`suspicious_powershell.yml`](rules/suspicious_powershell.yml) | high | Execution & Defense Evasion | PowerShell/pwsh with `-enc`, `-EncodedCommand`, or `FromBase64String`. |
| [`wmic_remote_xsl.yml`](rules/wmic_remote_xsl.yml) | high | Execution & Defense Evasion | `WMIC.exe /format:` fetching a remote HTTP(S) XSL stylesheet. |
| [`new_service_installed.yml`](rules/new_service_installed.yml) | high | Persistence & Account Changes | Service install (7045) whose `ImagePath` uses `cmd.exe`, PowerShell, `\Temp\`, `\Users\Public\`, or `\AppData\`. |
| [`scheduled_task_creation.yml`](rules/scheduled_task_creation.yml) | medium | Persistence & Account Changes | `schtasks /create` targeting PowerShell, `cmd.exe`, `wscript`, or `\Temp\`. |
| [`local_user_created.yml`](rules/local_user_created.yml) | medium | Persistence & Account Changes | Security 4720 or `net user ... /add`. |
| [`run_key_modification.yml`](rules/run_key_modification.yml) | high | Persistence & Account Changes | Sysmon registry write to `Run`/`RunOnce` pointing to temp, public, PowerShell, or `mshta`. |
| [`lsass_dump_cmdline.yml`](rules/lsass_dump_cmdline.yml) | critical | Credential Access & Lateral Movement | `comsvcs` + `MiniDump`, or `procdump` `lsass` with `-ma`. |
| [`ntds_sam_dump.yml`](rules/ntds_sam_dump.yml) | critical | Credential Access & Lateral Movement | `reg save` of `hklm\sam`, `hklm\system`, or `hklm\security`, or `ntdsutil ... ifm`. |
| [`rdp_failed_logon.yml`](rules/rdp_failed_logon.yml) | medium | Credential Access & Lateral Movement | Failed 4625 logons of type 3 or 10, excluding `127.0.0.1`, `::1`, and `-`. |
| [`remote_service_exec.yml`](rules/remote_service_exec.yml) | high | Credential Access & Lateral Movement | `services.exe` or `PSEXESVC.exe` spawning `cmd`, PowerShell, or `pwsh`. |

On real logs the pack produced immediate signal with low noise: the public 31.5 MB Security sample yields a CRITICAL Audit Log Cleared and a MEDIUM Local Account Created hit; this PC's System log yields one HIGH service-install hit (`C:\WINDOWS\temp\cpuz154\cpuz154_x64.sys`); this PC's 20 MiB Security log yields 0 hits.

Supported in v0.2.0:

- Field keys: any EventData key (case-insensitive), plus `EventID`, `Provider`, `Provider_Name`, and `Channel`.
- Modifiers: `|contains`, `|startswith`, `|endswith`, `|all`, plus `|re` and `|re|all` case-insensitive regex modifiers (malformed expressions never match); value lists are ORed by default and ANDed with `|all`.
- Conditions: selection blocks named `filter*` are excluded when the condition contains `not filter` (for example `condition: selection and not filter`). Otherwise any non-filter selection block matching counts as a hit. Wildcard conditions `1 of <prefix>*` and `all of <prefix>*` are supported.
- Matching is ASCII case-insensitive. Missing fields never match.

Included in v0.2.0: `|re` / `|re|all` regex modifiers and `1 of <prefix>*` / `all of <prefix>*` wildcard conditions. Not yet implemented (see Roadmap): selection lists as OR/AND groups, aggregation, and rule enrichment fields.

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

Root `SKILL.md` ships as an Agent Skill manifest (`npx skills add joe-shenouda/evtxlens`), and the MCP `query_events` tool accepts the same optional `severity` threshold.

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

Every tool in `tools/list` carries explicit MCP annotations: `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`, plus an `annotations.title`. All four hints are real JSON booleans, matching what the handlers actually do (local, read-only, offline, repeatable). The `initialize` result also includes a short `instructions` string stating that the server is read-only and offline.

```json
"annotations": {
  "title": "Export IOCs",
  "readOnlyHint": true,
  "destructiveHint": false,
  "idempotentHint": true,
  "openWorldHint": false
}
```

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

`evtxlens-ui [file.evtx] [rules-dir]` opens a file picker when started without arguments (or press `Ctrl+O` at any time); `Security.evtx` is loaded automatically only when present in the working directory or next to the exe. The rules directory falls back to `rules` next to the exe, so Start Menu launches find the installed Sigma rules.

<p align="center">
  <img src="docs/screenshot-severities.png" alt="evtxlens-ui severity-coded timeline: ERROR rows in red, WARNING rows in amber, INFO rows in blue, with the EventData inspector" width="920">
</p>
<p align="center"><sub>Severity-first timeline: ERROR, WARNING and INFO rows with the EventData inspector.</sub></p>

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

## Benchmarks (measured on this machine, v0.1.1 binaries)

**Test machine:** Windows 11 Pro (build 10.0.26300, Dutch locale), Intel Core i7-9700K (8 cores / 8 threads), 15.9 GB RAM, release profile (`lto = true`, `codegen-units = 1`, `strip = true`). Windows Event Viewer was launched with `eventvwr.exe /l:"<file>"` and timed with UI Automation from process start until its event count appeared.

Medians of 5 `evtxlens summary --json` runs and 3 Event Viewer runs per log. "Parse" is evtxlens' in-process `parse_ms`; "CLI wall" is full process wall time. CLI RAM is peak working set (sampled every 3 ms; the CLI exits after printing, so it has no idle state). Event Viewer RAM is the MMC working set 3 s after the event count appeared, plus peak working set for the run.

| Log | Size | Events | evtxlens parse | evtxlens CLI wall | evtxlens CLI peak RAM | Event Viewer load | Event Viewer idle / peak RAM | Speed-up |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| This PC Security log (`Security.evtx`, real) | 20.0 MiB | 20,708 | **282 ms** | **330 ms** | 68.8 MB | 9.81 s | 20.7 / 69.4 MB | **29.7×** |
| Public `security_big_sample.evtx` (real) | 30.1 MiB | 62,031 | **696 ms** | **780 ms** | 119.2 MB | 9.47 s | 21.7 / 69.3 MB | **12.1×** |
| Extended Security stress log | 180.0 MiB | 372,186 | **4.18 s** | **4.70 s** | 651.4 MB | 10.19 s | 21.6 / 69.5 MB | **2.2×** |

The 180.0 MiB stress log (188,747,776 bytes) is the 30.1 MiB public Security sample's chunks repeated 6× with monotonically renumbered chunk/record IDs and recomputed CRC32 checksums. Event Viewer reports all 372,186 events, so the comparison is like-for-like, but it is an extended corpus rather than a native 189 MB capture.

**Sigma overlay (all 14 bundled rules, wall time, medians of 3 runs):**

| Log | evtxlens sigma wall | Hits |
| :--- | ---: | :--- |
| This PC Security log (20,708 events) | 0.41 s | 0 |
| Public Security sample (62,031 events) | 1.00 s | 2: CRITICAL Audit Log Cleared, MEDIUM Local Account Created |
| Extended Security stress log (372,186 events) | 6.02 s | 12 (2 real hits × 6 copies) |

**Desktop client (`evtxlens-ui`, same 31.5 MB public Security log, 14 rules):**

| Metric | Result |
| :--- | ---: |
| Window visible (process start to window handle) | **105 ms** |
| Parse time shown in the UI top bar | 613 ms |
| Idle working set after load | 152.4 MB |
| Peak working set during load | 215.5 MB |

**Reading the numbers honestly:** evtxlens is much faster to a complete answer on 20–31 MB logs (12–30×) and still ~2.2× faster on the 180 MiB stress log, but it materializes every event and uses far more RAM than Event Viewer, which lazily renders rows and stayed near ~69 MB peak. Reducing that memory gap is the purpose of the v0.2 streaming work. Release binaries: CLI **3.13 MiB** (3,286,016 bytes, budget < 15 MB) and desktop app **10.74 MiB** (11,260,928 bytes). The desktop window-ready target of < 80 ms was not confirmed by wall-clock process-start measurement (105–137 ms observed including process creation).

Other functional checks: 68 KB Sysmon sample (20 events) 3 ms parse, 16 Sysmon-core events, 4 CallTrace events, 3 SHA-256 IOCs; attack sample with network indicators yields 2 external IPv4s, 2 domains, 1 URL (defanged and `--raw`), and 4 SHA-256 hashes; the MCP stdio smoke test covers `initialize`, `tools/list`, all 6 tools, workspace-escape rejection, unknown tool/method errors, and a BOM-prefixed frame.

## Testing

```bash
cargo test -p evtx-core -p evtx-cli
```

- `crates/evtx-core/tests/integration.rs` (8 tests): normalization, summary, presets, severity-first filtering, Sigma modifiers/filters, all 14 bundled rules parsing with zero skipped and matching representative events (plus filtered loopback RDP and benign PowerShell negatives), Sysmon and 4688 process trees, orphans, IOC extraction/defanging/raw filtering, and `.evtx` discovery.
- `crates/evtx-cli/tests/mcp_cli.rs` (3 tests): MCP initialize/tools/list/six-tool schema, workspace confinement for relative and absolute escapes, malformed frames on stderr only, BOM-prefixed frame handling, CLI help, and error exit codes.

GitHub Actions (`.github/workflows/ci.yml`) runs:

- **core-and-cli** on Ubuntu and Windows: `cargo fmt --all -- --check`, `cargo clippy -p evtx-core -p evtx-cli --all-targets -- -D warnings`, `cargo test -p evtx-core -p evtx-cli`, the release CLI build and a CLI entrypoint smoke check (`--version`, `--help`).
- **gpui-desktop-check** on Ubuntu and Windows: `cargo check -p evtx-ui` with the Linux desktop libraries installed.
- **ci-ok**: aggregate gate that turns green only when both job groups pass.

macOS GPUI checks run in a separate non-blocking `macos-gpui.yml` workflow (see [AGENTS.md](AGENTS.md)); core and CLI tests also passed the initial macOS matrix run, but macOS is intentionally left out of the blocking matrix so runner queues cannot stall `ci-ok`. A release workflow (`release.yml`, tags `v*` or manual dispatch) attaches prebuilt Linux, macOS and Windows archives with the CLI, desktop app and bundled rules to GitHub releases; Windows gets both `.tar.gz` and `.zip`. Dependabot auto-merge is restricted to `version-update:semver-patch` only, so minor (including Cargo 0.x) and major bumps wait for human review.

## Roadmap

1. **v0.3.0 — Streaming chunk-indexed loading**: mmap 64 KB EVTX chunks, decode only visible rows plus a background index, flat memory for 4 GB logs.
2. **v0.4.0 — Full Sigma boolean engine + expanded rule pack**: `1 of selection*`, `|re`, complex conditions, and a larger curated Windows/Sysmon rule pack beyond the 14 rules shipped since v0.1.1.
3. **v0.4.0 — Interactive search, process-tree tab, export**: live search input, indented process-tree view, one-click IOC/timeline export from the UI.
4. **v0.5.0 — Live local Windows channels + installers**: optional read-only tailing of `%SystemRoot%\System32\winevt\Logs\*.evtx` and signed release archives.

## Contributing

Project page: [www.shenouda.nl/evtxlens](https://www.shenouda.nl/evtxlens/). Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, quality gates, ground rules and the pull-request checklist. Release history lives in [CHANGELOG.md](CHANGELOG.md), and questions or ideas are welcome in [Discussions](https://github.com/joe-shenouda/evtxlens/discussions).

## License

MIT © 2026 Joe Shenouda. See [LICENSE](LICENSE).
