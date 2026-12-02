mod analyst;
mod collect;
mod model;
mod plan;
mod platform;
mod report;
mod scan;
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
    about = "Local host security audit CLI for Windows and Linux (OWASP ASVS L1–2 aligned). Mode and checks come from SecurityPlan.md; use `collect` for Linux telemetry and `analyst` for LLM analysis."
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
        Some(Commands::Analyst { report, output }) => {
            return analyst::run(&report, &output);
        }
        None => {}
    }

    let plan_path = resolve_plan_path(&cli.plan)?;
    let security_plan =
        load_plan(&plan_path).with_context(|| format!("load plan {}", plan_path.display()))?;
    let output = PathBuf::from(&security_plan.output);

    println!(
        "Platform: {} | Plan: {} (mode={}, asvs={} L{})",
        std::env::consts::OS,
        plan_path.display(),
        security_plan.mode.as_str(),
        security_plan.asvs_version,
        security_plan.asvs_level
    );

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
