mod analyst;
mod collect;
mod io_protect;
mod memory;
mod model;
mod plan;
mod platform;
mod report;
mod scan;
mod scrub;
mod sensitive_ports;
mod taskdetail;
mod watch;

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

use plan::{load_plan, RunMode};

#[derive(Debug, Parser)]
#[command(
    name = "security_tool",
    about = "Local host security audit CLI (OWASP ASVS-mapped host controls: partial V1/V7/V9/V10/V14). Mode and checks come from SecurityPlan.md; use `collect` for Linux telemetry, `analyst` for LLM analysis, `taskdetail` for process lineage + resources, and `memory` for clipboard risk / heap usage."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Path to the security plan markdown (YAML frontmatter + ASVS body). Used when no subcommand.
    #[arg(long, default_value = "SecurityPlan.md")]
    plan: PathBuf,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Stream Linux host telemetry (Modules A–F) into a plain-text report for external analysis
    Collect {
        /// Output path for the telemetry report
        #[arg(long, default_value = "security_report.txt")]
        output: PathBuf,
    },
    /// Analyze a collect report via local LLM (Ollama) or an OpenAI-compatible provider
    Analyst {
        /// Path to the telemetry report from `collect`
        #[arg(long, default_value = "security_report.txt")]
        report: PathBuf,
        /// Path for the Markdown analysis output
        #[arg(long, default_value = "analysis_report.md")]
        output: PathBuf,
        /// Allow sending scrubbed telemetry to a non-localhost LLM endpoint
        #[arg(long, default_value_t = false)]
        allow_remote_llm: bool,
    },
    /// Show one process with parents, subprocesses, and resource usage
    #[command(group(
        clap::ArgGroup::new("target")
            .required(true)
            .args(["pid", "name"])
    ))]
    Taskdetail {
        /// Target process ID
        #[arg(long)]
        pid: Option<u32>,
        /// Target process name (case-insensitive substring; expands each match)
        #[arg(long)]
        name: Option<String>,
        /// Optional path to write the same report text
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Clipboard risk classification (no plaintext) or process heap/VMA usage
    Memory {
        /// Keep clipboard after risk check (clipboard path only)
        #[arg(long, default_value_t = false)]
        keep: bool,
        /// Show process heap / VMA usage instead of clipboard check
        #[arg(long, default_value_t = false)]
        heap: bool,
        /// Target PID (required with --heap)
        #[arg(long)]
        pid: Option<u32>,
        /// Non-interactive heap range usage: start and end hex addresses (requires --heap)
        #[arg(long, num_args = 2, value_names = ["START", "END"])]
        usage: Option<Vec<String>>,
        /// Write range dump text to this file (requires --heap --usage)
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn resolve_plan_path(requested: &Path) -> Result<PathBuf> {
    if requested.is_file() {
        return Ok(requested.to_path_buf());
    }

    // Allow running the binary from any cwd when SecurityPlan.md sits beside the exe.
    if requested.is_relative() {
        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                let beside_exe = dir.join(requested);
                if beside_exe.is_file() {
                    return Ok(beside_exe);
                }
            }
        }
    }

    bail!(
        "plan file not found: {} (checked cwd and executable directory)",
        requested.display()
    )
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Collect { output }) => return collect::run_collect(&output),
        Some(Commands::Analyst {
            report,
            output,
            allow_remote_llm,
        }) => {
            return analyst::run(&report, &output, allow_remote_llm);
        }
        Some(Commands::Taskdetail { pid, name, output }) => {
            return taskdetail::run(pid, name, output.as_deref());
        }
        Some(Commands::Memory {
            keep,
            heap,
            pid,
            usage,
            output,
        }) => {
            return memory::run(keep, heap, pid, usage, output.as_deref());
        }
        None => {}
    }

    let plan_path = resolve_plan_path(&cli.plan)?;
    let security_plan =
        load_plan(&plan_path).with_context(|| format!("load plan {}", plan_path.display()))?;
    let output = PathBuf::from(&security_plan.output);

    let disabled = security_plan.checks.disabled_names();
    println!(
        "Platform: {} | Plan: {} (mode={}, asvs={} L{}, plan_sha256={})",
        std::env::consts::OS,
        plan_path.display(),
        security_plan.mode.as_str(),
        security_plan.asvs_version,
        security_plan.asvs_level,
        &security_plan.plan_sha256[..12.min(security_plan.plan_sha256.len())]
    );
    if !disabled.is_empty() {
        eprintln!(
            "warning: plan disables checks: {} — incomplete audit surface",
            disabled.join(", ")
        );
    }

    match security_plan.mode {
        RunMode::Scan => {
            let report = scan::run_scan(&security_plan);
            report::pdf::write_pdf(&report, &output)
                .with_context(|| format!("write PDF {}", output.display()))?;
            println!(
                "Scan complete: {} listening ports, {} findings, {} warnings",
                report.listening_ports.len(),
                report.findings.len(),
                report.warnings.len()
            );
            println!("Report: {}", output.display());
            if report.has_high_or_above() {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        RunMode::Watch => {
            watch::run_watch(&security_plan, &output)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}
