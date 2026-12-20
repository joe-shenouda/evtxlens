use crate::model::{EventRecord, Severity};
use anyhow::{Context, Result};
use evtx::{EvtxParser, ParserSettings};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

fn val_to_str(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Object(map) => {
            if let Some(text) = map.get("#text") {
                val_to_str(text)
            } else {
                serde_json::to_string(map).unwrap_or_default()
            }
        }
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn flatten_event_data(node: &Value, out: &mut BTreeMap<String, String>) {
    if let Some(obj) = node.as_object() {
        for (k, v) in obj {
            if k == "#attributes" {
                continue;
            }
            if let Some(arr) = v.as_array() {
                for item in arr {
                    if let Some(m) = item.as_object() {
                        if let (Some(attrs), Some(text)) = (m.get("#attributes"), m.get("#text")) {
                            if let Some(name) = attrs.get("Name").and_then(Value::as_str) {
                                out.insert(name.to_string(), val_to_str(text));
                                continue;
                            }
                        }
                    }
                    flatten_event_data(item, out);
                }
            } else if v.is_object() && v.get("#text").is_none() {
                flatten_event_data(v, out);
            } else {
                let s = val_to_str(v);
                if !s.is_empty() {
                    out.insert(k.clone(), s);
                }
            }
        }
    }
}

fn build_event_summary(event_id: u32, provider: &str, data: &BTreeMap<String, String>) -> String {
    let g = |k: &str| data.get(k).map(String::as_str).unwrap_or("");
    match event_id {
        1 => format!("ProcessCreate: {} | cmd={}", g("Image"), g("CommandLine")),
        3 => format!(
            "NetConnect: {} -> {}:{}",
            g("Image"),
            g("DestinationIp"),
            g("DestinationPort")
        ),
        11 => format!("FileCreate: {} -> {}", g("Image"), g("TargetFilename")),
        22 => format!("DnsQuery: {} -> {}", g("Image"), g("QueryName")),
        4624 => format!(
            "Logon OK: user={} type={} src={}",
            g("TargetUserName"),
            g("LogonType"),
            g("IpAddress")
        ),
        4625 => format!(
            "Logon FAIL: user={} status={} src={}",
            g("TargetUserName"),
            g("Status"),
            g("IpAddress")
        ),
        4688 => format!(
            "ProcNew: {} | cmd={}",
            g("NewProcessName"),
            g("CommandLine")
        ),
        4720 => format!(
            "UserCreated: {} by {}",
            g("TargetUserName"),
            g("SubjectUserName")
        ),
        7045 => format!(
            "ServiceInstalled: {} ({})",
            g("ServiceName"),
            g("ImagePath")
        ),
        1102 => format!("AuditLogCleared by {}", g("SubjectUserName")),
        _ => {
            let preview: Vec<String> = data
                .iter()
                .take(3)
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            if preview.is_empty() {
                format!("{provider} Event {event_id}")
            } else {
                preview.join(" | ")
            }
        }
    }
}

/// Normalize a single Windows Event JSON value (as emitted by `evtx` or test fixtures).
pub fn normalize_event_json(record_id: u64, fallback_ts: &str, root: &Value) -> EventRecord {
    let event_obj = root.get("Event").unwrap_or(root);
    let sys = event_obj.get("System").unwrap_or(&Value::Null);

    let event_id = match sys.get("EventID") {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0) as u32,
        Some(Value::Object(m)) => m
            .get("#text")
            .and_then(|v| val_to_str(v).parse::<u32>().ok())
            .unwrap_or(0),
        Some(Value::String(s)) => s.parse::<u32>().unwrap_or(0),
        _ => 0,
    };

    let level_num = sys
        .get("Level")
        .and_then(|v| val_to_str(v).parse::<u64>().ok())
        .unwrap_or(4);
    let channel = sys.get("Channel").map(val_to_str).unwrap_or_default();
    let computer = sys.get("Computer").map(val_to_str).unwrap_or_default();
    let provider = sys
        .get("Provider")
        .and_then(|p| p.get("#attributes"))
        .and_then(|a| a.get("Name"))
        .and_then(Value::as_str)
        .unwrap_or("Unknown")
        .to_string();

    let timestamp = sys
        .get("TimeCreated")
        .and_then(|t| t.get("#attributes"))
        .and_then(|a| a.get("SystemTime"))
        .and_then(Value::as_str)
        .unwrap_or(fallback_ts)
        .to_string();

    let mut event_data = BTreeMap::new();
    if let Some(ed) = event_obj.get("EventData") {
        flatten_event_data(ed, &mut event_data);
    }
    if let Some(ud) = event_obj.get("UserData") {
        flatten_event_data(ud, &mut event_data);
    }

    let user = event_data
        .get("User")
        .or_else(|| event_data.get("TargetUserName"))
        .or_else(|| event_data.get("SubjectUserName"))
        .cloned()
        .unwrap_or_default();

    let summary = build_event_summary(event_id, &provider, &event_data);

    EventRecord {
        record_id,
        timestamp,
        event_id,
        level: Severity::from_windows_level(level_num),
        channel,
        provider,
        computer,
        user,
        summary,
        event_data,
    }
}

/// Parse an entire binary `.evtx` file in parallel; returns (events, parse_duration_ms).
pub fn load_evtx_file(path: &Path, limit: Option<usize>) -> Result<(Vec<EventRecord>, u64)> {
    let t0 = Instant::now();
    let settings = ParserSettings::default().num_threads(0);
    let mut parser = EvtxParser::from_path(path)
        .with_context(|| format!("Opening EVTX file {}", path.display()))?
        .with_configuration(settings);

    let mut records = Vec::new();
    for item in parser.records_json_value() {
        let Ok(raw) = item else { continue };
        let ts_fallback = raw.timestamp.to_rfc3339();
        records.push(normalize_event_json(
            raw.event_record_id,
            &ts_fallback,
            &raw.data,
        ));
        if let Some(max_n) = limit {
            if records.len() >= max_n {
                break;
            }
        }
    }

    // Severity-first optional default or chronological sort by timestamp then record_id
    records.sort_by(|a, b| {
        a.timestamp
            .cmp(&b.timestamp)
            .then(a.record_id.cmp(&b.record_id))
    });
    Ok((records, t0.elapsed().as_millis() as u64))
}
