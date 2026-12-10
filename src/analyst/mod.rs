//! LLM analyst: send a collect report to Ollama / OpenAI-compatible chat API.

mod client;
mod config;
mod prompt;

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{bail, Context, Result};

use config::{remote_llm_allowed, LlmConfig};
use crate::io_protect;
use crate::scrub;

/// Load env + prompt + report, call the LLM, print to stdout, and write `--output`.
pub fn run(report_path: &Path, output_path: &Path, allow_remote_llm: bool) -> Result<ExitCode> {
    let config = LlmConfig::from_env().context("load LLM config")?;
    let (system_prompt, prompt_source) = prompt::load_system_prompt()?;
    let report = fs::read_to_string(report_path)
        .with_context(|| format!("read report {}", report_path.display()))?;

    if report.trim().is_empty() {
        bail!("report is empty: {}", report_path.display());
    }

    if !config.is_local {
        if !remote_llm_allowed(allow_remote_llm) {
            bail!(
                "LLM base URL `{}` is remote. Host telemetry would leave this machine. \
                 Re-run with `--allow-remote-llm` or set LLM_ALLOW_REMOTE=1, \
                 or use a local Ollama endpoint (127.0.0.1 / localhost).",
                config.base_url
            );
        }
        eprintln!(
            "warning: sending scrubbed host telemetry to remote LLM at {}",
            config.base_url
        );
    }

    let scrubbed = scrub::scrub_report(&report);

    match &prompt_source {
        Some(path) => println!("Analyst prompt: {}", path.display()),
        None => println!("Analyst prompt: built-in default (security.md not found)"),
    }
    println!(
        "Analyst provider: {:?} | model: {} | base: {} | local={}",
        config.provider, config.model, config.base_url, config.is_local
    );
    println!("Analyst report: {}", report_path.display());

    let analysis = client::chat_completion(&config, &system_prompt, &scrubbed)
        .context("LLM chat completion")?;

    println!("\n{analysis}\n");

    io_protect::ensure_parent_dir(output_path)?;
    fs::write(output_path, format!("{analysis}\n"))
        .with_context(|| format!("write analysis {}", output_path.display()))?;
    io_protect::protect_report_file(output_path)?;
    println!("Analysis written: {}", output_path.display());

    Ok(ExitCode::SUCCESS)
}
