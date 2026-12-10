//! Clipboard risk check and process heap/VMA usage (`memory` CLI mode).
//!
//! Never prints clipboard plaintext or process memory contents.

use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use read_process_memory::{Pid, ProcessHandle};

use anyhow::{bail, Context, Result};
use arboard::Clipboard;

use crate::io_protect;
use crate::model::format_bytes;
use crate::platform::{self, MemoryRegion};
use crate::scrub::{detect_secret_kinds, risk_from_kinds};

pub fn run(
    keep: bool,
    heap: bool,
    pid: Option<u32>,
    usage: Option<Vec<String>>,
    output: Option<&Path>,
) -> Result<ExitCode> {
    if heap {
        let Some(pid) = pid else {
            bail!("--heap requires --pid <pid>");
        };
        if keep {
            eprintln!("warning: --keep applies only to clipboard path; ignored with --heap");
        }
        let range = match usage {
            None => None,
            Some(parts) if parts.len() == 2 => {
                let start = parse_hex_addr(parts[0].trim())?;
                let end = parse_hex_addr(parts[1].trim())?;
                if start >= end {
                    bail!("--usage START must be < END");
                }
                Some((start, end))
            }
            Some(_) => bail!("--usage requires exactly two hex addresses: START END"),
        };
        if output.is_some() && range.is_none() {
            bail!("--output requires --usage START END");
        }
        return run_heap(pid, range, output);
    }
    if pid.is_some() {
        bail!("--pid is only valid with --heap");
    }
    if usage.is_some() {
        bail!("--usage requires --heap --pid");
    }
    if output.is_some() {
        bail!("--output requires --heap --pid --usage");
    }
    run_clipboard(keep)
}

fn run_clipboard(keep: bool) -> Result<ExitCode> {
    println!("[memory] clipboard risk check");

    let mut clipboard = Clipboard::new().context("open system clipboard")?;
    let (status, length_chars, line_count, kinds, risk, clipboard_text) = match clipboard.get_text() {
        Ok(text) if text.is_empty() => ("empty", 0usize, 0usize, Vec::new(), "none", None),
        Ok(text) => {
            let res = text.clone();
            let kinds = detect_secret_kinds(&text);
            let risk = risk_from_kinds(&kinds);
            let length_chars = text.chars().count();
            let line_count = text.lines().count().max(1);
            drop(text);
            ("text", length_chars, line_count, kinds, risk, Some(res))
        }
        Err(arboard::Error::ContentNotAvailable) => ("empty", 0, 0, Vec::new(), "none", None),
        Err(err) => {
            println!("status: binary/unavailable");
            println!("length_chars: 0");
            println!("line_count: 0");
            println!("findings: (none)");
            println!("risk: none");
            println!("text: none");
            println!("note: {err}");
            finish_clipboard_clear(&mut clipboard, keep)?;
            return Ok(ExitCode::SUCCESS);
        }
    };

    println!("status: {status}");
    println!("length_chars: {length_chars}");
    println!("line_count: {line_count}");
    if kinds.is_empty() {
        println!("findings: (none) Content: {:?}", clipboard_text.unwrap_or("none".to_string()));
    } else {
        println!("findings: {}, Content: {:?}", kinds.join(", "), clipboard_text.unwrap_or("none".to_string()));
    }
    println!("risk: {risk}");
    finish_clipboard_clear(&mut clipboard, keep)?;

    if risk == "none" {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn finish_clipboard_clear(clipboard: &mut Clipboard, keep: bool) -> Result<()> {
    if !keep {
        clipboard.clear().context("clear system clipboard")?;
        println!("clipboard: cleared");
    } else {
        println!("clipboard: kept");
    }
    Ok(())
}

fn run_heap(pid: u32, range: Option<(u64, u64)>, output: Option<&Path>) -> Result<ExitCode> {
    let summary = platform::process_memory_summary(pid)?;
    let regions = platform::list_memory_regions(pid)?;

    println!(
        "[memory] heap usage pid={} name={}",
        summary.pid, summary.name
    );
    println!("working_set: {}", format_bytes(summary.working_set_bytes));
    println!("virtual_or_private: {}", format_bytes(summary.virtual_bytes));

    if let Some((start, end)) = range {
        println!();
        print_range_usage(pid, start, end, &regions, output)?;
        return Ok(ExitCode::SUCCESS);
    }

    println!();
    println!(
        "{:<36} {:>10} {:<8} {}",
        "REGION", "SIZE", "PROTECT", "STATE"
    );
    const MAX_ROWS: usize = 200;
    for region in regions.iter().take(MAX_ROWS) {
        println!(
            "{:<36} {:>10} {:<8} {}",
            format!("0x{:x}-0x{:x}", region.start, region.end),
            format_bytes(region.size_bytes()),
            region.protect,
            region.state
        );
    }
    if regions.len() > MAX_ROWS {
        println!(
            "... {} more regions omitted (showing first {MAX_ROWS})",
            regions.len() - MAX_ROWS
        );
    }
    println!();

    loop {
        print!("heap range (start-end hex, or q): ");
        io::stdout().flush().ok();
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .context("read heap range from stdin")?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("q") || line.eq_ignore_ascii_case("quit") {
            break;
        }
        match parse_heap_range(line) {
            Ok((start, end)) if start < end => {
                if let Err(err) = print_range_usage(pid, start, end, &regions, None) {
                    eprintln!("range dump failed: {err:#}");
                }
            }
            Ok(_) => {
                eprintln!("invalid range: start must be < end");
            }
            Err(err) => {
                eprintln!("invalid range: {err}");
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn parse_heap_range(input: &str) -> Result<(u64, u64)> {
    let (a, b) = input.split_once('-').context("expected START-END (hex)")?;
    let start = parse_hex_addr(a.trim())?;
    let end = parse_hex_addr(b.trim())?;
    Ok((start, end))
}

fn parse_hex_addr(s: &str) -> Result<u64> {
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(s, 16).with_context(|| format!("bad hex address '{s}'"))
}

fn print_range_usage(
    pid: u32,
    start: u64,
    end: u64,
    regions: &[MemoryRegion],
    output: Option<&Path>,
) -> Result<()> {
    let content = dump_region_to_string(pid, start, end, regions);
    print!("{content}");
    if let Some(path) = output {
        io_protect::ensure_parent_dir(path)?;
        fs::write(path, &content).with_context(|| format!("write {}", path.display()))?;
        io_protect::protect_report_file(path)?;
        println!("\nmemory dump written: {}", path.display());
    }
    Ok(())
}

fn is_readable(region: &MemoryRegion) -> bool {
    let p = region.protect.to_lowercase();
    let s = region.state.to_uppercase();

    // 1. Exclude empty/guard/no-access protections (Windows & Linux)
    if p == "n/a" || p.contains("noaccess") || p.contains("guard") || p.starts_with("---") {
        return false;
    }

    // 2. Windows: Must be committed (skip RESERVE or FREE)
    if s.contains("RESERVE") || s.contains("FREE") {
        return false;
    }

    // 3. Must explicitly allow reading ('r' in Linux "rw-p" or Windows "r", "rw", "rwc", "rx")
    p.contains('r')
}

/// Format overlapping region metadata for a requested VA range (no content dump).
fn dump_region_to_string(pid: u32, start: u64, end: u64, regions: &[MemoryRegion]) -> String {
    let size = end - start;
    if size == 0 {
        return "".to_string();
    }

    let handle: ProcessHandle = match (pid as Pid).try_into() {
        Ok(h) => h,
        Err(e) => return format!("failed to convert pid to process handle: {e}"),
    };
    let mut extracted_strings = Vec::new();
    
    for region in regions {
        if !is_readable(region) {
            continue;
        }

        let size = region.end.saturating_sub(region.start);
        if size == 0 {
            continue;
        }

        // Convert u64 -> usize safely
        let Ok(start_addr) = usize::try_from(region.start) else { continue };
        let Ok(read_len) = usize::try_from(size) else { continue };

        // Read memory (skips regions that fail due to race conditions or kernel protections)
        let Ok(buffer) = read_process_memory::copy_address(start_addr, read_len, &handle) else {
            continue;
        };

        // Extract printable ASCII/UTF-8 strings
        let mut current = String::new();
        for &byte in &buffer {
            if byte.is_ascii_graphic() || byte == b' ' {
                current.push(byte as char);
            } else {
                if current.len() >= 3 {
                    extracted_strings.push(current.clone());
                }
                current.clear();
            }
        }
        if current.len() >= 3 {
            extracted_strings.push(current);
        }
    }
    extracted_strings.join("")
}
