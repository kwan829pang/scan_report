use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::Result;

use super::writer::ReportWriter;

const SYSCTLS: &[(&str, &str)] = &[
    (
        "kernel.randomize_va_space",
        "/proc/sys/kernel/randomize_va_space",
    ),
    ("net.ipv4.ip_forward", "/proc/sys/net/ipv4/ip_forward"),
    (
        "fs.protected_symlinks",
        "/proc/sys/fs/protected_symlinks",
    ),
    (
        "fs.protected_hardlinks",
        "/proc/sys/fs/protected_hardlinks",
    ),
    ("kernel.kptr_restrict", "/proc/sys/kernel/kptr_restrict"),
    ("kernel.dmesg_restrict", "/proc/sys/kernel/dmesg_restrict"),
];

pub fn collect(w: &mut ReportWriter) -> Result<()> {
    w.section("Module A: System & Kernel Identity")?;

    write_os_release(w)?;
    write_uname(w)?;
    write_uptime(w)?;
    write_sysctls(w)?;

    w.blank()?;
    w.flush()?;
    Ok(())
}

fn write_os_release(w: &mut ReportWriter) -> Result<()> {
    w.line("--- OS release (/etc/os-release) ---")?;
    match fs::read_to_string("/etc/os-release") {
        Ok(text) => {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                w.line(line)?;
            }
        }
        Err(e) => w.warn(&format!("cannot read /etc/os-release: {e}"))?,
    }
    Ok(())
}

fn write_uname(w: &mut ReportWriter) -> Result<()> {
    w.line("--- Kernel / arch ---")?;
    match Command::new("uname").args(["-r", "-m"]).output() {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            let parts: Vec<&str> = text.split_whitespace().collect();
            if parts.len() >= 2 {
                w.kv("kernel_release", parts[0])?;
                w.kv("machine", parts[1])?;
            } else {
                w.kv("uname", text.trim())?;
            }
        }
        Ok(out) => {
            w.warn(&format!(
                "uname failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))?;
        }
        Err(e) => w.warn(&format!("uname unavailable: {e}"))?,
    }
    Ok(())
}

fn write_uptime(w: &mut ReportWriter) -> Result<()> {
    w.line("--- Uptime ---")?;
    match fs::read_to_string("/proc/uptime") {
        Ok(text) => {
            let secs = text
                .split_whitespace()
                .next()
                .unwrap_or("0")
                .parse::<f64>()
                .unwrap_or(0.0);
            w.kv("uptime_seconds", &format!("{secs:.0}"))?;
            w.kv("uptime_human", &format_duration(secs))?;
        }
        Err(e) => w.warn(&format!("cannot read /proc/uptime: {e}"))?,
    }
    Ok(())
}

fn write_sysctls(w: &mut ReportWriter) -> Result<()> {
    w.line("--- Kernel security sysctls ---")?;
    for (name, path) in SYSCTLS {
        if !Path::new(path).exists() {
            w.kv(name, "unavailable")?;
            continue;
        }
        match fs::read_to_string(path) {
            Ok(v) => w.kv(name, v.trim())?,
            Err(e) => w.kv(name, &format!("error: {e}"))?,
        }
    }
    Ok(())
}

fn format_duration(secs: f64) -> String {
    let total = secs as u64;
    let days = total / 86_400;
    let hours = (total % 86_400) / 3_600;
    let mins = (total % 3_600) / 60;
    format!("{days}d {hours}h {mins}m")
}
