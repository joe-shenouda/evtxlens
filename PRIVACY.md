# Privacy Policy

Last updated: 21 December 2026

**evtxlens** (the native Windows Event Viewer `evtxlens-ui`, the `evtxlens` CLI and the `evtxlens mcp` stdio MCP server) is a local-first DFIR tool published by Joseph Shenouda at https://github.com/joe-shenouda/evtxlens. It runs on your machine and does not collect, transmit, or sell personal data.

## What evtxlens does not do

- No telemetry, analytics, crash reporting, or usage tracking.
- No outbound network connections, remote API calls, or cloud storage.
- No user accounts, sign-in, authentication tokens, or third-party service integrations.
- It does not upload the event logs you open, the parsed events, the process trees, the Sigma results, or the indicators it extracts.
- Evidence files are opened read-only and are never modified.

## Data on your machine

- The desktop viewer and the CLI read the `.evtx` files you open or point them at. Output is shown in the window or printed to stdout, or written only to files you explicitly export.
- The MCP server (`evtxlens mcp`) speaks JSON-RPC 2.0 over stdin/stdout, exposes six read-only tools, confines every path to the workspace passed via `--root`, and never opens a network listener.
- Extracted indicators are defanged by default (`hxxp`, `[.]`).

## Distribution

Prebuilt archives and source are published on GitHub releases. The MCP server manifest is published on the official MCP Registry. Those platforms process downloads under their own privacy policies.

## Data retention and deletion

Nothing is stored by evtxlens on any server; there is no server-side copy. Local exports remain yours to keep or delete.

## Contact

Questions about this policy: Joseph Shenouda, info@shenouda.nl, or open an issue at https://github.com/joe-shenouda/evtxlens/issues.
