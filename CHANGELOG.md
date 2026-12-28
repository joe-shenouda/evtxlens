# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-28

### Fixed

- Windows desktop app no longer opens to a missing `Security.evtx` error from Start Menu: it now shows a welcome screen with an **Open .evtx file...** button and `Ctrl+O` file picker, and resolves the bundled `rules` folder next to the installed exe when the working directory has none.
- Installer shortcuts and post-install launch now set the working directory to the install folder.
- Installer smoke test now verifies the installed README and rules are present.

## [0.2.0] - 2026-12-28

### Added

- Sigma matcher `|re` (and `|re|all`) case-insensitive regex modifier with non-panicking handling of malformed expressions (#3).
- Sigma `1 of <prefix>*` and `all of <prefix>*` wildcard condition evaluation (#5).
- `--severity <critical|error|warning|info|verbose>` threshold filter on `evtxlens query` and optional `severity` parameter on the MCP `query_events` tool (#4).
- Root `SKILL.md` Agent Skill manifest for `npx skills add joe-shenouda/evtxlens`.
- Project page at [www.shenouda.nl/evtxlens](https://www.shenouda.nl/evtxlens/) with real GPUI screenshots, benchmarks, Sigma rule coverage, CLI quick start, and annotated MCP tool documentation. Cargo package metadata (`homepage`, `repository`), the GitHub repository homepage, and README links now point to the project page.

## [0.1.2] - 2026-12-21

### Fixed

- MCP tool annotations: all six tools in `tools/list` now declare `annotations.title`, `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false` as explicit JSON booleans. This addresses the M8ven Trust Index "Tool annotations" finding and meets the OpenAI MCP directory requirement that all four hints be present and boolean.
- `initialize` now returns read-only/offline `instructions` for hosts.

### Changed

- MCP CLI test now asserts annotations on every tool (title present, all four hints boolean and correct).
- README MCP section documents the annotations; version bumped to 0.1.2.

## [0.1.1] - 2026-12-20

### Added

- 12 curated Sigma starter rules for Windows/Sysmon logs: audit log cleared, shadow copy deletion, LOLBin download, WMI process spawn, suspicious service install, scheduled task creation, local account creation, Run-key modification, LSASS dump command line, NTDS/SAM hive extraction, failed RDP/network logon (loopback filtered), and service-manager shell spawn. With the two existing rules, `rules/` now ships **14 rules**, all using only the current matcher feature set.
- `bundled_sigma_rules_all_parse_with_zero_skipped` and `bundled_sigma_rules_match_representative_events` integration tests covering every bundled rule, plus a loopback-filter negative and a benign PowerShell negative (8 core tests total).
- Windows release asset `evtxlens-vX.Y.Z-x86_64-pc-windows-msvc.zip` packaged alongside the existing `.tar.gz` archive.
- README desktop screenshots (Sigma badges on a real Security log, mixed ERROR/WARNING/INFO timeline) and a measured benchmark table comparing evtxlens with Windows Event Viewer on real Security logs and a 180 MiB extended stress log.

### Changed

- Dependabot auto-merge is now restricted to `version-update:semver-patch` updates only. Minor updates (including breaking Cargo 0.x bumps such as `evtx` 0.8 -> 0.17) and major updates pause for human review.
- Trimmed the GitHub repository description for profile cards.
- Bumped the workspace and crate versions to 0.1.1.

### Fixed

- Reverted the evtx 0.8.5 -> 0.17.0 Dependabot bump (evtx 0.17 removed `Timestamp::to_rfc3339` used by evtx-core); `evtx` stays on 0.8 until the reader is migrated.
- Hardened the aggregate `ci-ok` job: it now always runs (`if: always()`) and fails unless `core-and-cli` and `gpui-desktop-check` both succeeded, so skipped or failed jobs can no longer satisfy branch protection or Dependabot auto-merge.

## [0.1.0] - 2026-12-20

### Added

- Initial release: native Rust + GPUI Windows Event Viewer workspace with `evtx-core` (reader/normalizer), `evtxlens` headless DFIR CLI + stdio MCP server and `evtxlens-ui` desktop viewer.
- CLI commands: `summary`, `query`, `tree`, `sigma`, `iocs` and `mcp`, with `--json` output where applicable and exit code 1 when Sigma hits are found.
- DFIR presets (All, Critical & Error, Sysmon core, Logons, Process creation, Persistence), severity-first filtering, process-tree reconstruction from Sysmon ID 1 and Security 4688, Sigma YAML matcher (`|contains`, `|startswith`, `|endswith`, `|all`, `not filter*`), IOC extraction with default defanging, and a workspace-confined 6-tool JSON-RPC 2.0 stdio MCP server.
- Bundled Sigma rules `rules/suspicious_powershell.yml` and `rules/wmic_remote_xsl.yml`; 6 core integration tests and 3 MCP/CLI tests.
- Cross-platform CI (Ubuntu and Windows, stable Rust): rustfmt, clippy, tests, release CLI build, CLI entrypoint smoke check, GPUI desktop crate check, separate macOS GPUI workflow and aggregate `ci-ok`.
- OpenSSF Scorecard workflow, Dependabot for github-actions and cargo with patch/minor auto-merge, CONTRIBUTING, CODEOWNERS, PR template and issue templates.
