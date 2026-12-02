//! LLM analyst: send a collect report to Ollama / OpenAI-compatible chat API.

mod client;
mod config;
mod prompt;

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result};

use config::LlmConfig;

/// Load env + prompt + report, call the LLM, print to stdout, and write `--output`.
pub fn run(report_path: &Path, output_path: &Path) -> Result<ExitCode> {
    let config = LlmConfig::from_env().context("load LLM config")?;
    let (system_prompt, prompt_source) = prompt::load_system_prompt()?;
    let report = fs::read_to_string(report_path)
        .with_context(|| format!("read report {}", report_path.display()))?;

    if report.trim().is_empty() {
        anyhow::bail!("report is empty: {}", report_path.display());
    }

    match &prompt_source {
        Some(path) => println!("Analyst prompt: {}", path.display()),
        None => println!("Analyst prompt: built-in default (security.md not found)"),
    }
    println!(
        "Analyst provider: {:?} | model: {} | base: {}",
        config.provider, config.model, config.base_url
    );
    println!("Analyst report: {}", report_path.display());

    let analysis = client::chat_completion(&config, &system_prompt, &report)
        .context("LLM chat completion")?;

    println!("\n{analysis}\n");

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create output dir {}", parent.display()))?;
        }
    }
    fs::write(output_path, format!("{analysis}\n"))
        .with_context(|| format!("write analysis {}", output_path.display()))?;
    println!("Analysis written: {}", output_path.display());

    Ok(ExitCode::SUCCESS)
}
