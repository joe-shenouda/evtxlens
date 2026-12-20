# Security Policy

evtxlens is a DFIR triage tool that handles hostile input by design. These guarantees are enforced in code and covered by tests:

1. **100% offline and read-only.** evtxlens never modifies `.evtx` evidence files, makes zero network calls, and never executes extracted command lines. Output is limited to stdout and explicit local files.
2. **Workspace path confinement.** `evtxlens mcp` resolves every requested path with `canonicalize()` and requires `Path::starts_with(--root)` before opening it. Relative traversal (`../`), absolute paths outside the root, and symlinks that resolve outside the root are rejected.
3. **Defanged IOCs by default.** External IPv4 addresses, domains, and URLs are exported defanged (`[.]`, `hxxp`) unless `--raw` is explicitly passed (or `"defang": false` in the MCP tool).
4. **Clean JSON-RPC stdout.** The stdio MCP server writes only JSON-RPC responses to stdout. Malformed frames and diagnostics are isolated on stderr.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through this repository's GitHub Security Advisories tab rather than opening a public issue. Include a minimal reproducer, the affected version or commit, and the impact you observed. This is a personal open-source project, so responses are best-effort.

## Scope notes

- Parsing relies on the pure-Rust `evtx` crate (`0.8.x`). Parser crashes or resource exhaustion on malformed logs are in scope for reports.
- `evtxlens` accepts arbitrary local files as evidence; only the MCP server enforces a workspace root. Do not expose the CLI or MCP server as a network service.
- Path checks happen immediately before opening each path. Do not replace files inside the workspace root concurrently with an active MCP session.
