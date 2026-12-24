mod mcp;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use evtx_core::analysis::{
    build_process_tree, extract_iocs_from_events, query_events_with_severity, summarize_events,
};
use evtx_core::model::{PresetFilter, ProcessNode, Severity};
use evtx_core::reader::load_evtx_file;
use evtx_core::sigma::{load_sigma_rules_dir, run_sigma_rules};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, Copy, ValueEnum)]
enum SeverityArg {
    Critical,
    Error,
    Warning,
    Info,
    Verbose,
}

impl From<SeverityArg> for Severity {
    fn from(arg: SeverityArg) -> Self {
        match arg {
            SeverityArg::Critical => Self::Critical,
            SeverityArg::Error => Self::Error,
            SeverityArg::Warning => Self::Warning,
            SeverityArg::Info => Self::Info,
            SeverityArg::Verbose => Self::Verbose,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "evtxlens",
    version,
    about = "Fast Rust EVTX triage CLI, Sigma matcher & MCP server"
)]
struct Cli {
    #[arg(long, global = true, default_value = ".")]
    root: PathBuf,
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Parse an .evtx file and print parse latency, severity counts, and top Event IDs
    Summary {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Filter events by DFIR preset, Event ID, severity threshold, or substring (severity-first by default)
    Query {
        path: PathBuf,
        #[arg(long, default_value = "all")]
        preset: String,
        #[arg(long)]
        event_id: Option<u32>,
        #[arg(long, value_enum)]
        severity: Option<SeverityArg>,
        #[arg(long)]
        text: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Reconstruct parent-child process trees (Sysmon ID 1 / Security ID 4688)
    Tree {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Run local Sigma YAML detection rules against an .evtx file
    Sigma {
        path: PathBuf,
        #[arg(long, default_value = "rules")]
        rules: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Extract and defang external IPv4s, DNS domains, URLs, and SHA-256 hashes
    Iocs {
        path: PathBuf,
        #[arg(long)]
        raw: bool,
    },
    /// Start the built-in read-only JSON-RPC 2.0 stdio MCP server
    Mcp,
}

fn print_tree(nodes: &[ProcessNode], depth: usize) {
    for n in nodes {
        let indent = "  ".repeat(depth);
        println!(
            "{indent}+-- [PID {}] {} ({}) | {}",
            n.pid, n.image, n.user, n.command_line
        );
        print_tree(&n.children, depth + 1);
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.cmd {
        Commands::Summary { path, json } => {
            let (evs, ms) = load_evtx_file(&path, None)?;
            let sum = summarize_events(&path.display().to_string(), &evs, ms);
            if json {
                println!("{}", serde_json::to_string_pretty(&sum)?);
            } else {
                println!(
                    "evtxlens summary | {} | {} events parsed in {} ms",
                    sum.file_path, sum.total_events, sum.parse_ms
                );
                println!("  Window   : {} -> {}", sum.time_start, sum.time_end);
                println!("  Severity : {:?}", sum.severity_counts);
                println!("  Top IDs  : {:?}", sum.top_event_ids);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Query {
            path,
            preset,
            event_id,
            severity,
            text,
            limit,
            json,
        } => {
            let pf = PresetFilter::from_name(&preset).unwrap_or(PresetFilter::All);
            let (evs, _) = load_evtx_file(&path, None)?;
            let hits: Vec<_> = query_events_with_severity(
                &evs,
                pf,
                event_id,
                severity.map(Severity::from),
                text.as_deref(),
                true,
            )
            .into_iter()
            .take(limit)
            .cloned()
            .collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
            } else {
                for ev in &hits {
                    println!(
                        "[{:8}] {} ID:{:<5} {}",
                        ev.level.as_str(),
                        ev.timestamp,
                        ev.event_id,
                        ev.summary
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Tree { path, json } => {
            let (evs, _) = load_evtx_file(&path, None)?;
            let roots = build_process_tree(&evs);
            if json {
                println!("{}", serde_json::to_string_pretty(&roots)?);
            } else {
                print_tree(&roots, 0);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Sigma { path, rules, json } => {
            let (evs, _) = load_evtx_file(&path, None)?;
            let rule_set = load_sigma_rules_dir(&rules)?;
            let hits = run_sigma_rules(&evs, &rule_set);
            if json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
            } else {
                println!(
                    "Loaded {} Sigma rule(s) -> {} hit(s)",
                    rule_set.len(),
                    hits.len()
                );
                for h in &hits {
                    println!(
                        "  [{}] {} | rec#{} ID:{} {}",
                        h.level, h.rule_title, h.record_id, h.event_id, h.summary
                    );
                }
            }
            Ok(if hits.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Commands::Iocs { path, raw } => {
            let (evs, _) = load_evtx_file(&path, None)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&extract_iocs_from_events(&evs, !raw))?
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Mcp => {
            mcp::run_stdio_mcp(&cli.root)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}
