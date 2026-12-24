use crate::model::{EventRecord, EvtxSummary, IocExport, PresetFilter, ProcessNode, Severity};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;

pub fn matches_preset(ev: &EventRecord, preset: PresetFilter) -> bool {
    match preset {
        PresetFilter::All => true,
        PresetFilter::HighSeverity => matches!(ev.level, Severity::Critical | Severity::Error),
        PresetFilter::SysmonCore => matches!(ev.event_id, 1 | 3 | 11 | 22),
        PresetFilter::Logons => matches!(ev.event_id, 4624 | 4625 | 4648 | 4672),
        PresetFilter::ProcessCreation => matches!(ev.event_id, 1 | 4688),
        PresetFilter::Persistence => matches!(ev.event_id, 7045 | 4697 | 4698 | 4720 | 1102),
    }
}

pub fn query_events<'a>(
    events: &'a [EventRecord],
    preset: PresetFilter,
    event_id_filter: Option<u32>,
    text_query: Option<&str>,
    severity_first: bool,
) -> Vec<&'a EventRecord> {
    query_events_with_severity(
        events,
        preset,
        event_id_filter,
        None,
        text_query,
        severity_first,
    )
}

pub fn query_events_with_severity<'a>(
    events: &'a [EventRecord],
    preset: PresetFilter,
    event_id_filter: Option<u32>,
    min_severity: Option<Severity>,
    text_query: Option<&str>,
    severity_first: bool,
) -> Vec<&'a EventRecord> {
    let q_low = text_query
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let mut out: Vec<&EventRecord> = events
        .iter()
        .filter(|ev| matches_preset(ev, preset))
        .filter(|ev| event_id_filter.map(|id| ev.event_id == id).unwrap_or(true))
        .filter(|ev| min_severity.map(|sev| ev.level <= sev).unwrap_or(true))
        .filter(|ev| {
            let Some(needle) = &q_low else { return true };
            ev.summary.to_ascii_lowercase().contains(needle)
                || ev.provider.to_ascii_lowercase().contains(needle)
                || ev.user.to_ascii_lowercase().contains(needle)
                || ev
                    .event_data
                    .values()
                    .any(|v| v.to_ascii_lowercase().contains(needle))
        })
        .collect();

    if severity_first {
        out.sort_by(|a, b| a.level.cmp(&b.level).then(b.timestamp.cmp(&a.timestamp)));
    }
    out
}

pub fn summarize_events(file_path: &str, events: &[EventRecord], parse_ms: u64) -> EvtxSummary {
    let mut sev_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut id_counts: HashMap<u32, usize> = HashMap::new();
    let mut prov_counts: HashMap<String, usize> = HashMap::new();
    let mut user_counts: HashMap<String, usize> = HashMap::new();

    for ev in events {
        *sev_counts.entry(ev.level.as_str().to_string()).or_insert(0) += 1;
        *id_counts.entry(ev.event_id).or_insert(0) += 1;
        *prov_counts.entry(ev.provider.clone()).or_insert(0) += 1;
        if !ev.user.is_empty() {
            *user_counts.entry(ev.user.clone()).or_insert(0) += 1;
        }
    }

    let mut top_ids: Vec<(u32, usize)> = id_counts.into_iter().collect();
    top_ids.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    top_ids.truncate(10);

    let mut top_provs: Vec<(String, usize)> = prov_counts.into_iter().collect();
    top_provs.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    top_provs.truncate(8);

    let mut top_users: Vec<(String, usize)> = user_counts.into_iter().collect();
    top_users.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    top_users.truncate(8);

    EvtxSummary {
        file_path: file_path.to_string(),
        total_events: events.len(),
        parse_ms,
        time_start: events
            .first()
            .map(|e| e.timestamp.clone())
            .unwrap_or_default(),
        time_end: events
            .last()
            .map(|e| e.timestamp.clone())
            .unwrap_or_default(),
        severity_counts: sev_counts,
        top_event_ids: top_ids,
        top_providers: top_provs,
        top_users,
    }
}

/// Reconstruct parent -> child process execution trees from Sysmon ID 1 & Security ID 4688.
pub fn build_process_tree(events: &[EventRecord]) -> Vec<ProcessNode> {
    let mut nodes: Vec<ProcessNode> = Vec::new();
    for ev in events {
        if ev.event_id != 1 && ev.event_id != 4688 {
            continue;
        }
        let g = |k: &str| ev.event_data.get(k).cloned().unwrap_or_default();
        // Sysmon ID 1 names the new process in `ProcessId`; Security 4688 names the
        // new process in `NewProcessId` and puts the creator in `ProcessId`.
        let pid = if ev.event_id == 4688 && !g("NewProcessId").is_empty() {
            g("NewProcessId")
        } else if !g("ProcessId").is_empty() {
            g("ProcessId")
        } else {
            g("NewProcessId")
        };
        let ppid = if !g("ParentProcessId").is_empty() {
            g("ParentProcessId")
        } else {
            g("ProcessId")
        };
        let p_key = if !g("ProcessGuid").is_empty() {
            g("ProcessGuid")
        } else {
            format!("{}:{}", ev.computer, pid)
        };
        let parent_key = if !g("ParentProcessGuid").is_empty() {
            g("ParentProcessGuid")
        } else {
            format!("{}:{}", ev.computer, ppid)
        };
        let image = if !g("Image").is_empty() {
            g("Image")
        } else {
            g("NewProcessName")
        };
        nodes.push(ProcessNode {
            process_key: p_key,
            parent_key,
            pid,
            ppid,
            image,
            command_line: g("CommandLine"),
            user: ev.user.clone(),
            timestamp: ev.timestamp.clone(),
            record_id: ev.record_id,
            children: Vec::new(),
        });
    }

    let key_set: BTreeSet<String> = nodes.iter().map(|n| n.process_key.clone()).collect();
    let mut children_map: HashMap<String, Vec<ProcessNode>> = HashMap::new();
    let mut roots: Vec<ProcessNode> = Vec::new();

    for node in nodes {
        if !node.parent_key.is_empty()
            && node.parent_key != node.process_key
            && key_set.contains(&node.parent_key)
        {
            children_map
                .entry(node.parent_key.clone())
                .or_default()
                .push(node);
        } else {
            roots.push(node);
        }
    }

    fn attach(node: &mut ProcessNode, map: &mut HashMap<String, Vec<ProcessNode>>) {
        if let Some(mut kids) = map.remove(&node.process_key) {
            for k in &mut kids {
                attach(k, map);
            }
            node.children = kids;
        }
    }

    for r in &mut roots {
        attach(r, &mut children_map);
    }
    roots
}

fn defang(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let scheme_fixed = if lower.starts_with("https://") {
        format!("hxxps://{}", &s[8..])
    } else if lower.starts_with("http://") {
        format!("hxxp://{}", &s[7..])
    } else {
        s.to_string()
    };
    scheme_fixed.replace('.', "[.]")
}

fn is_external_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_rfc1918 =
        o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168);
    let is_local = o[0] == 127 || o[0] == 0 || (o[0] == 169 && o[1] == 254) || ip.is_multicast();
    !is_rfc1918 && !is_local
}

/// Extract and defang external IPv4s, DNS queries/domains, URLs, and SHA-256 hashes from events.
pub fn extract_iocs_from_events(events: &[EventRecord], defang_out: bool) -> IocExport {
    let ip_re = Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap();
    let url_re = Regex::new(r#"(?i)\bhttps?://[^\s<>'"()]+"#).unwrap();
    let sha_re = Regex::new(r"\b[0-9a-fA-F]{64}\b").unwrap();
    let dom_re = Regex::new(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|xyz|top|ru|cn|info|biz|invalid|test)\b").unwrap();

    let (mut ips, mut doms, mut urls, mut shas) = (
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
    );
    let fmt = |s: &str| if defang_out { defang(s) } else { s.to_string() };

    for ev in events {
        if let Some(q) = ev.event_data.get("QueryName") {
            if q.contains('.') {
                doms.insert(fmt(&q.to_ascii_lowercase()));
            }
        }
        for val in ev.event_data.values() {
            for m in ip_re.find_iter(val) {
                if let Ok(ip) = m.as_str().parse::<Ipv4Addr>() {
                    if is_external_ipv4(ip) {
                        ips.insert(fmt(m.as_str()));
                    }
                }
            }
            for m in url_re.find_iter(val) {
                urls.insert(fmt(m.as_str().trim_end_matches(['.', ',', ';', ')'])));
            }
            for m in sha_re.find_iter(val) {
                shas.insert(m.as_str().to_ascii_lowercase());
            }
            for m in dom_re.find_iter(val) {
                doms.insert(fmt(&m.as_str().to_ascii_lowercase()));
            }
        }
    }

    let total = ips.len() + doms.len() + urls.len() + shas.len();
    IocExport {
        total,
        ipv4: ips.into_iter().collect(),
        domains: doms.into_iter().collect(),
        urls: urls.into_iter().collect(),
        sha256: shas.into_iter().collect(),
    }
}
