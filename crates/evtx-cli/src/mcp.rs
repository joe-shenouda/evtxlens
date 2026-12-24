use anyhow::Result;
use evtx_core::analysis::{
    build_process_tree, extract_iocs_from_events, query_events_with_severity, summarize_events,
};
use evtx_core::discover_evtx_files;
use evtx_core::model::{PresetFilter, Severity};
use evtx_core::reader::load_evtx_file;
use evtx_core::sigma::{load_sigma_rules_dir, run_sigma_rules};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

fn safe_workspace_path(root: &Path, raw: &str) -> std::result::Result<PathBuf, String> {
    let root_canon = root.canonicalize().map_err(|e| e.to_string())?;
    let p = Path::new(raw);
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else {
        root_canon.join(p)
    };
    let canon = candidate
        .canonicalize()
        .map_err(|e| format!("Invalid path '{raw}': {e}"))?;
    if !canon.starts_with(&root_canon) {
        return Err(format!("Path escapes workspace boundary: {raw}"));
    }
    Ok(canon)
}

/// Build a tool definition with explicit MCP tool annotations. Every evtxlens tool is
/// strictly read-only, non-destructive, idempotent, and closed-world (local workspace only).
fn tool_definition(name: &str, title: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "annotations": {
            "title": title,
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        }
    })
}

pub fn handle_mcp_request(root: &Path, req: &Value) -> Option<Value> {
    let req_id = req.get("id")?.clone();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "evtxlens-mcp", "version": env!("CARGO_PKG_VERSION") },
            "instructions": "Read-only, offline DFIR triage. Every tool operates on local .evtx files confined to the --root workspace, never modifies evidence, and makes no network calls."
        })),
        "tools/list" => Ok(json!({
            "tools": [
                tool_definition(
                    "list_evtx_files",
                    "List EVTX files",
                    "List .evtx files inside the workspace",
                    json!({ "type": "object", "properties": {} })
                ),
                tool_definition(
                    "summarize_evtx",
                    "Summarize EVTX",
                    "Parse and summarize an .evtx file read-only",
                    json!({ "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"] })
                ),
                tool_definition(
                    "query_events",
                    "Query events",
                    "Filter .evtx events by DFIR preset, EventID, severity threshold, or text",
                    json!({ "type": "object", "properties": { "path": { "type": "string" }, "preset": { "type": "string" }, "event_id": { "type": "integer" }, "severity": { "type": "string", "enum": ["critical", "error", "warning", "info", "verbose"] }, "query": { "type": "string" }, "limit": { "type": "integer" } }, "required": ["path"] })
                ),
                tool_definition(
                    "build_process_tree",
                    "Build process tree",
                    "Reconstruct Sysmon 1 / Security 4688 process trees",
                    json!({ "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"] })
                ),
                tool_definition(
                    "run_sigma_rules",
                    "Run Sigma rules",
                    "Evaluate local Sigma YAML rules against an .evtx file",
                    json!({ "type": "object", "properties": { "path": { "type": "string" }, "rules_dir": { "type": "string" } }, "required": ["path"] })
                ),
                tool_definition(
                    "export_iocs",
                    "Export IOCs",
                    "Extract and defang IPs, domains, URLs, and SHA-256 hashes",
                    json!({ "type": "object", "properties": { "path": { "type": "string" }, "defang": { "type": "boolean" } }, "required": ["path"] })
                )
            ]
        })),
        "tools/call" => dispatch_tool(root, req.get("params").unwrap_or(&Value::Null)),
        _ => Err(format!("Method not found: {method}")),
    };

    Some(match result {
        Ok(v) => json!({ "jsonrpc": "2.0", "id": req_id, "result": v }),
        Err(e) => {
            json!({ "jsonrpc": "2.0", "id": req_id, "error": { "code": -32602, "message": e } })
        }
    })
}

fn dispatch_tool(root: &Path, params: &Value) -> std::result::Result<Value, String> {
    let tool = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params.get("arguments").unwrap_or(&Value::Null);

    let payload: Value = match tool {
        "list_evtx_files" => {
            let files: Vec<String> = discover_evtx_files(root)
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            json!({ "count": files.len(), "files": files })
        }
        "summarize_evtx" => {
            let p = safe_workspace_path(
                root,
                args.get("path")
                    .and_then(Value::as_str)
                    .ok_or("Missing 'path'")?,
            )?;
            let (evs, ms) = load_evtx_file(&p, None).map_err(|e| e.to_string())?;
            serde_json::to_value(summarize_events(&p.display().to_string(), &evs, ms))
                .map_err(|e| e.to_string())?
        }
        "query_events" => {
            let p = safe_workspace_path(
                root,
                args.get("path")
                    .and_then(Value::as_str)
                    .ok_or("Missing 'path'")?,
            )?;
            let preset = args
                .get("preset")
                .and_then(Value::as_str)
                .and_then(PresetFilter::from_name)
                .unwrap_or(PresetFilter::All);
            let eid = args
                .get("event_id")
                .and_then(Value::as_u64)
                .map(|n| n as u32);
            let sev = match args.get("severity").and_then(Value::as_str) {
                Some(raw) => Some(
                    Severity::from_name(raw)
                        .ok_or_else(|| format!("Invalid severity '{raw}'"))?,
                ),
                None => None,
            };
            let q = args.get("query").and_then(Value::as_str);
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
            let (evs, _) = load_evtx_file(&p, None).map_err(|e| e.to_string())?;
            let matched: Vec<_> = query_events_with_severity(&evs, preset, eid, sev, q, true)
                .into_iter()
                .take(limit)
                .cloned()
                .collect();
            json!({ "matched": matched.len(), "events": matched })
        }
        "build_process_tree" => {
            let p = safe_workspace_path(
                root,
                args.get("path")
                    .and_then(Value::as_str)
                    .ok_or("Missing 'path'")?,
            )?;
            let (evs, _) = load_evtx_file(&p, None).map_err(|e| e.to_string())?;
            let tree = build_process_tree(&evs);
            json!({ "roots": tree.len(), "tree": tree })
        }
        "run_sigma_rules" => {
            let p = safe_workspace_path(
                root,
                args.get("path")
                    .and_then(Value::as_str)
                    .ok_or("Missing 'path'")?,
            )?;
            let rdir_raw = args
                .get("rules_dir")
                .and_then(Value::as_str)
                .unwrap_or("rules");
            let rdir = safe_workspace_path(root, rdir_raw)?;
            let (evs, _) = load_evtx_file(&p, None).map_err(|e| e.to_string())?;
            let rules = load_sigma_rules_dir(&rdir).map_err(|e| e.to_string())?;
            let hits = run_sigma_rules(&evs, &rules);
            json!({ "rules_loaded": rules.len(), "hits_count": hits.len(), "hits": hits })
        }
        "export_iocs" => {
            let p = safe_workspace_path(
                root,
                args.get("path")
                    .and_then(Value::as_str)
                    .ok_or("Missing 'path'")?,
            )?;
            let defang = args.get("defang").and_then(Value::as_bool).unwrap_or(true);
            let (evs, _) = load_evtx_file(&p, None).map_err(|e| e.to_string())?;
            serde_json::to_value(extract_iocs_from_events(&evs, defang))
                .map_err(|e| e.to_string())?
        }
        _ => return Err(format!("Unknown MCP tool: {tool}")),
    };

    let text = serde_json::to_string_pretty(&payload).unwrap_or_default();
    Ok(json!({ "content": [{ "type": "text", "text": text }], "structuredContent": payload }))
}

pub fn run_stdio_mcp(root: &Path) -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        // Windows PowerShell prepends a UTF-8 BOM to the first native pipe frame.
        let line = line.strip_prefix('\u{feff}').unwrap_or(&line);
        if line.trim().is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(line) else {
            eprintln!("[evtxlens-mcp] Dropped malformed JSON-RPC frame");
            continue;
        };
        if let Some(resp) = handle_mcp_request(root, &req) {
            writeln!(stdout, "{}", serde_json::to_string(&resp)?)?;
            stdout.flush()?;
        }
    }
    Ok(())
}
