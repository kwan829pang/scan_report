//! Cloud instance security telemetry collector (Linux).
//! Streams Modules A–F into a plain-text report per `collect_spec.md`.

#[cfg(target_os = "linux")]
mod cloud;
#[cfg(target_os = "linux")]
mod identity;
#[cfg(target_os = "linux")]
mod network;
#[cfg(target_os = "linux")]
mod packages;
#[cfg(target_os = "linux")]
mod persistence;
#[cfg(target_os = "linux")]
mod redact;
#[cfg(target_os = "linux")]
mod system;
#[cfg(target_os = "linux")]
mod writer;

use std::path::Path;
use std::process::ExitCode;

use anyhow::Result;

/// Run the collect pipeline. Linux-only; writes streaming text report to `output`.
#[cfg(target_os = "linux")]
pub fn run_collect(output: &Path) -> Result<ExitCode> {
    use writer::ReportWriter;

    let mut w = ReportWriter::create(output)?;
    system::collect(&mut w)?;
    packages::collect(&mut w)?;
    network::collect(&mut w)?;
    identity::collect(&mut w)?;
    persistence::collect(&mut w)?;
    cloud::collect(&mut w)?;
    w.flush()?;
    println!("Collect complete: {}", output.display());
    Ok(ExitCode::SUCCESS)
}

/// Collect is Linux-only (see `collect_spec.md`).
#[cfg(not(target_os = "linux"))]
pub fn run_collect(_output: &Path) -> Result<ExitCode> {
    anyhow::bail!("collect mode targets Linux cloud instances only (see collect_spec.md)");
}
