use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Critical = 1,
    Error = 2,
    Warning = 3,
    Info = 4,
    Verbose = 5,
}

impl Severity {
    pub fn from_windows_level(level: u64) -> Self {
        match level {
            1 => Self::Critical,
            2 => Self::Error,
            3 => Self::Warning,
            5 => Self::Verbose,
            _ => Self::Info,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::Error => "ERROR",
            Self::Warning => "WARNING",
            Self::Info => "INFO",
            Self::Verbose => "VERBOSE",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" => Some(Self::Critical),
            "error" => Some(Self::Error),
            "warning" | "warn" => Some(Self::Warning),
            "info" | "information" => Some(Self::Info),
            "verbose" => Some(Self::Verbose),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PresetFilter {
    All,
    HighSeverity,
    SysmonCore,      // Event IDs 1, 3, 11, 22
    Logons,          // Event IDs 4624, 4625, 4648, 4672
    ProcessCreation, // Event IDs 1, 4688
    Persistence,     // Event IDs 7045, 4697, 4698, 4720, 1102
}

impl PresetFilter {
    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "high" | "high-severity" | "errors" => Some(Self::HighSeverity),
            "sysmon" | "sysmon-core" => Some(Self::SysmonCore),
            "logons" | "auth" => Some(Self::Logons),
            "process" | "process-creation" => Some(Self::ProcessCreation),
            "persistence" | "services" => Some(Self::Persistence),
            _ => None,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::All => "All Events",
            Self::HighSeverity => "Critical & Error",
            Self::SysmonCore => "Sysmon (1/3/11/22)",
            Self::Logons => "Logons (4624/4625)",
            Self::ProcessCreation => "Process (1/4688)",
            Self::Persistence => "Persistence (7045/1102)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRecord {
    pub record_id: u64,
    pub timestamp: String,
    pub event_id: u32,
    pub level: Severity,
    pub channel: String,
    pub provider: String,
    pub computer: String,
    pub user: String,
    pub summary: String,
    pub event_data: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaHit {
    pub rule_id: String,
    pub rule_title: String,
    pub level: String,
    pub record_id: u64,
    pub timestamp: String,
    pub event_id: u32,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessNode {
    pub process_key: String,
    pub parent_key: String,
    pub pid: String,
    pub ppid: String,
    pub image: String,
    pub command_line: String,
    pub user: String,
    pub timestamp: String,
    pub record_id: u64,
    pub children: Vec<ProcessNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IocExport {
    pub total: usize,
    pub ipv4: Vec<String>,
    pub domains: Vec<String>,
    pub urls: Vec<String>,
    pub sha256: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvtxSummary {
    pub file_path: String,
    pub total_events: usize,
    pub parse_ms: u64,
    pub time_start: String,
    pub time_end: String,
    pub severity_counts: BTreeMap<String, usize>,
    pub top_event_ids: Vec<(u32, usize)>,
    pub top_providers: Vec<(String, usize)>,
    pub top_users: Vec<(String, usize)>,
}
