# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
