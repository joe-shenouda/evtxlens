use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_base(tag: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "evtxlens-cli-{tag}-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir_all(&base).unwrap();
    base
}

fn run_mcp(root: &Path, input: &str) -> std::process::Output {
    let exe = env!("CARGO_BIN_EXE_evtxlens");
    let mut child = Command::new(exe)
        .args(["mcp", "--root"])
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn evtxlens mcp");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().expect("wait for evtxlens mcp")
}

fn json_lines(bytes: &[u8]) -> Vec<Value> {
    String::from_utf8(bytes.to_vec())
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("non-JSON stdout line {line:?}: {e}"))
        })
        .collect()
}

#[test]
fn mcp_lists_all_tools_and_confines_paths_to_root() {
    let base = temp_base("mcp");
    let root = base.join("workspace");
    fs::create_dir_all(root.join("rules")).unwrap();
    fs::write(root.join("Sysmon.evtx"), b"placeholder").unwrap();
    fs::write(root.join("notes.txt"), b"ignore me").unwrap();
    fs::write(root.join("rules").join("rule.yml"), b"title: placeholder").unwrap();
    let outside = base.join("outside.evtx");
    fs::write(&outside, b"outside").unwrap();

    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"cli-test","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_evtx_files","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"summarize_evtx","arguments":{"path":"../outside.evtx"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"summarize_evtx","arguments":{"path":outside.to_string_lossy()}}}),
    ];
    let input: String = requests
        .iter()
        .map(|req| format!("{}\n", serde_json::to_string(req).unwrap()))
        .collect();

    let output = run_mcp(&root, &input);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "valid MCP frames must not write to stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let responses = json_lines(&output.stdout);
    assert_eq!(
        responses.len(),
        5,
        "notification must not produce a response"
    );
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "evtxlens-mcp");
    assert!(responses[0]["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("Read-only"));

    assert_eq!(responses[1]["id"], 2);
    let tool_names: Vec<&str> = responses[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "list_evtx_files",
            "summarize_evtx",
            "query_events",
            "build_process_tree",
            "run_sigma_rules",
            "export_iocs"
        ]
    );

    let tools = responses[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 6);
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let annotations = tool["annotations"]
            .as_object()
            .unwrap_or_else(|| panic!("{name} is missing annotations"));
        let title = annotations
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{name} is missing annotations.title"));
        assert!(
            !title.is_empty(),
            "{name} annotations.title must not be empty"
        );
        for (key, expected) in [
            ("readOnlyHint", true),
            ("destructiveHint", false),
            ("idempotentHint", true),
            ("openWorldHint", false),
        ] {
            let value = annotations
                .get(key)
                .unwrap_or_else(|| panic!("{name} is missing annotations.{key}"));
            assert!(
                value.is_boolean(),
                "{name}.annotations.{key} must be an explicit JSON boolean, got {value}"
            );
            assert_eq!(
                value.as_bool().unwrap(),
                expected,
                "{name}.annotations.{key} has the wrong value"
            );
        }
    }

    assert_eq!(responses[2]["id"], 3);
    let listed = &responses[2]["result"]["structuredContent"];
    assert_eq!(listed["count"], 1);
    assert!(listed["files"][0]
        .as_str()
        .unwrap()
        .ends_with("Sysmon.evtx"));

    for idx in [3usize, 4usize] {
        assert_eq!(responses[idx]["id"], idx + 1);
        assert_eq!(responses[idx]["error"]["code"], -32602);
        assert!(
            responses[idx]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("escapes workspace boundary"),
            "unexpected error payload: {}",
            responses[idx]
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn mcp_reports_unknown_methods_and_drops_malformed_lines_on_stderr_only() {
    let root = temp_base("errors");
    let input = format!(
        "{{ this is not json\n{}\n{}\n\u{feff}{}\n",
        serde_json::to_string(&json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nope","arguments":{}}})).unwrap(),
        serde_json::to_string(&json!({"jsonrpc":"2.0","id":3,"method":"unknown/method"})).unwrap(),
        serde_json::to_string(&json!({"jsonrpc":"2.0","id":4,"method":"tools/list"})).unwrap()
    );

    let output = run_mcp(&root, &input);
    assert!(output.status.success());
    let responses = json_lines(&output.stdout);
    assert_eq!(responses.len(), 3);
    assert_eq!(responses[0]["id"], 2);
    assert_eq!(responses[0]["error"]["code"], -32602);
    assert!(responses[0]["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Unknown MCP tool"));
    assert_eq!(responses[1]["id"], 3);
    assert_eq!(responses[1]["error"]["code"], -32602);
    assert!(responses[1]["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Method not found"));
    assert_eq!(
        responses[2]["id"], 4,
        "a BOM-prefixed frame must still parse"
    );
    assert_eq!(responses[2]["result"]["tools"].as_array().unwrap().len(), 6);
    assert!(String::from_utf8_lossy(&output.stderr).contains("Dropped malformed JSON-RPC frame"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_help_and_error_exit_codes_match_cli_contract() {
    let exe = env!("CARGO_BIN_EXE_evtxlens");
    let help = Command::new(exe).arg("--help").output().unwrap();
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    for command in ["summary", "query", "tree", "sigma", "iocs", "mcp"] {
        assert!(
            stdout.contains(command),
            "--help missing {command}: {stdout}"
        );
    }
    assert!(stdout.contains("--root"));

    let missing = Command::new(exe)
        .args(["summary", "definitely-not-a-real-file.evtx"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).starts_with("error:"));
    assert!(missing.stdout.is_empty());
}
