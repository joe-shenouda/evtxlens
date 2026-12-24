---
name: evtxlens
description: Read-only offline Windows Event Log (.evtx) DFIR triage, Sigma YAML matcher, process-tree builder, IOC defanger, and workspace-confined MCP server. Use to summarize, filter by severity/preset, match Sigma rules, or export JSON timelines from .evtx artifacts.
---

# evtxlens

Native Rust + GPUI Windows Event Viewer replacement and headless DFIR CLI with zero network calls.

## CLI Commands

- **Summary:** `evtxlens summary <file.evtx> --json`
- **Query with severity threshold & DFIR presets:** `evtxlens query <file.evtx> --preset all --severity error --limit 50 --json`
- **Process tree (Sysmon 1 / Security 4688):** `evtxlens tree <file.evtx> --json`
- **Sigma YAML matching (supports `|contains`, `|startswith`, `|endswith`, `|re`, `|all`, `1 of selection*`, `all of selection*`, `not filter*`):** `evtxlens sigma <file.evtx> --rules rules --json` (exits `1` when hits are found, `0` when clean, `2` on error)
- **Defanged IOC extraction:** `evtxlens iocs <file.evtx>`
- **Read-only workspace-confined MCP server:** `evtxlens --root <evidence_dir> mcp`
