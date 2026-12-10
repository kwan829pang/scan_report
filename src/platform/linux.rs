use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use sysinfo::System;

use crate::model::{FirewallSnapshot, ListeningPort, ProcessInfo, ServiceInfo, StartupEntry};
use crate::sensitive_ports;

pub fn list_listening_ports() -> Result<Vec<ListeningPort>> {
    let inode_to_pid = build_inode_pid_map();
    let names = process_name_map();
    let mut ports = Vec::new();
    ports.extend(parse_proc_net("/proc/net/tcp", "TCP", true, &inode_to_pid, &names)?);
    ports.extend(parse_proc_net("/proc/net/tcp6", "TCP", true, &inode_to_pid, &names)?);
    ports.extend(parse_proc_net("/proc/net/udp", "UDP", false, &inode_to_pid, &names)?);
    ports.extend(parse_proc_net("/proc/net/udp6", "UDP", false, &inode_to_pid, &names)?);
    ports.sort_by(|a, b| {
        a.port
            .cmp(&b.port)
            .then(a.protocol.cmp(&b.protocol))
            .then(a.local_address.cmp(&b.local_address))
    });
    ports.dedup_by(|a, b| {
        a.protocol == b.protocol
            && a.local_address == b.local_address
            && a.port == b.port
            && a.pid == b.pid
    });
    Ok(ports)
}

fn process_name_map() -> HashMap<u32, String> {
    let mut sys = System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    sys.processes()
        .iter()
        .map(|(pid, proc)| (pid.as_u32(), proc.name().to_string_lossy().into_owned()))
        .collect()
}

fn build_inode_pid_map() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let link = link.to_string_lossy();
            if let Some(inode_str) = link.strip_prefix("socket:[") {
                if let Some(inode_str) = inode_str.strip_suffix(']') {
                    if let Ok(inode) = inode_str.parse::<u64>() {
                        map.insert(inode, pid);
                    }
                }
            }
        }
    }
    map
}

fn parse_proc_net(
    path: &str,
    protocol: &str,
    tcp_listen_only: bool,
    inode_to_pid: &HashMap<u64, u32>,
    names: &HashMap<u32, String>,
) -> Result<Vec<ListeningPort>> {
    if !Path::new(path).exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path).with_context(|| format!("failed to read {path}"))?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        if tcp_listen_only {
            // st == 0A is LISTEN
            if cols[3] != "0A" {
                continue;
            }
        }
        let (addr, port) = parse_hex_endpoint(cols[1])?;
        // For UDP, include sockets that look bound (non-zero port)
        if !tcp_listen_only && port == 0 {
            continue;
        }
        let inode: u64 = cols[9].parse().unwrap_or(0);
        let pid = inode_to_pid.get(&inode).copied();
        let program_name = pid
            .and_then(|p| names.get(&p).cloned())
            .unwrap_or_else(|| "unknown".to_string());
        out.push(ListeningPort {
            protocol: protocol.to_string(),
            local_address: addr,
            port,
            pid,
            program_name,
        });
    }
    Ok(out)
}

fn parse_hex_endpoint(endpoint: &str) -> Result<(String, u16)> {
    let (addr_hex, port_hex) = endpoint
        .split_once(':')
        .context("invalid /proc/net endpoint")?;
    let port = u16::from_str_radix(port_hex, 16).context("invalid port hex")?;
    let addr = if addr_hex.len() == 8 {
        let ip = u32::from_str_radix(addr_hex, 16).context("invalid ipv4 hex")?;
        Ipv4Addr::from(u32::from_le(ip)).to_string()
    } else if addr_hex.len() == 32 {
        let mut bytes = [0u8; 16];
        for (i, chunk) in addr_hex.as_bytes().chunks(8).enumerate() {
            let part = std::str::from_utf8(chunk).context("ipv6 hex utf8")?;
            let val = u32::from_str_radix(part, 16).context("ipv6 hex parse")?;
            let le = val.to_le_bytes();
            bytes[i * 4..i * 4 + 4].copy_from_slice(&le);
        }
        Ipv6Addr::from(bytes).to_string()
    } else {
        addr_hex.to_string()
    };
    Ok((addr, port))
}

pub fn list_active_services() -> Result<Vec<ServiceInfo>> {
    let output = Command::new("systemctl")
        .args([
            "list-units",
            "--type=service",
            "--state=running",
            "--no-pager",
            "--plain",
        ])
        .output();

    match output {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut services = Vec::new();
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with("UNIT") {
                    continue;
                }
                let name = line.split_whitespace().next().unwrap_or("").to_string();
                if name.ends_with(".service") {
                    services.push(ServiceInfo {
                        name,
                        status: "running".to_string(),
                    });
                }
            }
            Ok(services)
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr);
            Err(anyhow::anyhow!("systemctl failed: {err}"))
        }
        Err(e) => Err(e.into()),
    }
}

pub fn list_startup_entries() -> Result<Vec<StartupEntry>> {
    let mut entries = Vec::new();
    let output = Command::new("systemctl")
        .args([
            "list-unit-files",
            "--type=service",
            "--state=enabled",
            "--no-pager",
            "--plain",
        ])
        .output();
    if let Ok(out) = output {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("UNIT") {
                continue;
            }
            let mut parts = line.split_whitespace();
            if let Some(name) = parts.next() {
                if name.ends_with(".service") {
                    entries.push(StartupEntry {
                        name: name.to_string(),
                        source: "systemd enabled".to_string(),
                    });
                }
            }
        }
    }

    for path in [
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/xdg/autostart",
        "/etc/init.d",
    ] {
        if let Ok(rd) = fs::read_dir(path) {
            for entry in rd.flatten() {
                entries.push(StartupEntry {
                    name: entry.file_name().to_string_lossy().into_owned(),
                    source: path.to_string(),
                });
            }
        }
    }
    Ok(entries)
}

pub fn firewall_snapshot() -> Result<FirewallSnapshot> {
    if let Ok(out) = Command::new("ufw").args(["status", "verbose"]).output() {
        if out.status.success() {
            let summary = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let enabled = Some(summary.to_ascii_lowercase().contains("status: active"));
            let rules = summary
                .lines()
                .skip_while(|l| !l.contains("--"))
                .skip(1)
                .map(str::to_string)
                .filter(|l| !l.trim().is_empty())
                .take(80)
                .collect();
            return Ok(FirewallSnapshot {
                summary,
                enabled,
                rules,
            });
        }
    }

    if let Ok(out) = Command::new("nft").args(["list", "ruleset"]).output() {
        if out.status.success() {
            let summary = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let rules = summary.lines().take(80).map(str::to_string).collect();
            return Ok(FirewallSnapshot {
                summary: if summary.is_empty() {
                    "nftables ruleset empty".to_string()
                } else {
                    summary.chars().take(4000).collect()
                },
                enabled: Some(!summary.is_empty()),
                rules,
            });
        }
    }

    if let Ok(out) = Command::new("iptables").args(["-L", "-n"]).output() {
        if out.status.success() {
            let summary = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let rules = summary.lines().take(80).map(str::to_string).collect();
            return Ok(FirewallSnapshot {
                summary,
                enabled: Some(true),
                rules,
            });
        }
    }

    Ok(FirewallSnapshot {
        summary: "Firewall tooling unavailable (ufw/nft/iptables)".to_string(),
        enabled: None,
        rules: Vec::new(),
    })
}

pub fn verify_process_signatures(processes: &mut [ProcessInfo]) -> Result<()> {
    use std::collections::HashMap;

    let mut cache: HashMap<String, (String, String)> = HashMap::new();
    for proc in processes.iter_mut() {
        let Some(path) = proc.path.clone() else {
            proc.signature_status = "Unknown".to_string();
            continue;
        };
        if let Some((status, publisher)) = cache.get(&path) {
            proc.signature_status = status.clone();
            proc.publisher = publisher.clone();
            continue;
        }
        let (status, publisher) = linux_path_trust(&path);
        proc.signature_status = status.clone();
        proc.publisher = publisher.clone();
        cache.insert(path, (status, publisher));
    }
    Ok(())
}

fn linux_path_trust(path: &str) -> (String, String) {
    if !Path::new(path).exists() {
        return ("Unknown".to_string(), String::new());
    }

    if let Some(pkg) = dpkg_package_for(path) {
        return ("Packaged".to_string(), pkg);
    }
    if let Some(pkg) = rpm_package_for(path) {
        return ("Packaged".to_string(), pkg);
    }
    ("Unpackaged".to_string(), String::new())
}

fn dpkg_package_for(path: &str) -> Option<String> {
    let output = Command::new("dpkg").args(["-S", path]).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    // "bash: /usr/bin/bash" or multi-package "foo, bar: /path"
    let line = text.lines().next()?.trim();
    let pkg = line.split(':').next()?.trim();
    if pkg.is_empty() {
        None
    } else {
        Some(pkg.split(',').next()?.trim().to_string())
    }
}

fn rpm_package_for(path: &str) -> Option<String> {
    let output = Command::new("rpm").args(["-qf", path]).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() || text.contains("not owned") {
        None
    } else {
        Some(text)
    }
}

pub fn is_sensitive_port(port: u16) -> bool {
    sensitive_ports::is_sensitive_port(port)
}

pub fn is_cleartext_http_port(port: u16) -> bool {
    sensitive_ports::is_cleartext_http_port(port)
}

pub fn hostname() -> String {
    System::host_name().unwrap_or_else(|| "unknown-host".to_string())
}

pub fn os_label() -> String {
    format!(
        "Linux {}",
        System::os_version().unwrap_or_else(|| "unknown".to_string())
    )
}

/// Process RSS/VSZ-style summary from `/proc` + sysinfo name (no memory content).
pub fn process_memory_summary(pid: u32) -> Result<crate::platform::ProcessMemorySummary> {
    use crate::platform::ProcessMemorySummary;
    use sysinfo::{Pid, ProcessesToUpdate};

    let status_path = format!("/proc/{pid}/status");
    let status = fs::read_to_string(&status_path)
        .with_context(|| format!("read {status_path} (process missing or inaccessible)"))?;

    let mut rss_kb: u64 = 0;
    let mut size_kb: u64 = 0;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss_kb = parse_status_kb(rest);
        } else if let Some(rest) = line.strip_prefix("VmSize:") {
            size_kb = parse_status_kb(rest);
        }
    }

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let name = sys
        .process(Pid::from_u32(pid))
        .map(|p| p.name().to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("pid-{pid}"));

    Ok(ProcessMemorySummary {
        pid,
        name,
        working_set_bytes: rss_kb.saturating_mul(1024),
        virtual_bytes: size_kb.saturating_mul(1024),
    })
}

fn parse_status_kb(rest: &str) -> u64 {
    rest.split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// List mapped regions from `/proc/<pid>/maps` (metadata only; never reads `/proc/<pid>/mem`).
pub fn list_memory_regions(pid: u32) -> Result<Vec<crate::platform::MemoryRegion>> {
    use crate::platform::MemoryRegion;

    let maps_path = format!("/proc/{pid}/maps");
    let maps = fs::read_to_string(&maps_path)
        .with_context(|| format!("read {maps_path} (process missing or inaccessible)"))?;

    let mut regions = Vec::new();
    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let Some(range) = parts.next() else {
            continue;
        };
        let Some(perms) = parts.next() else {
            continue;
        };
        let Some((start_s, end_s)) = range.split_once('-') else {
            continue;
        };
        let Ok(start) = u64::from_str_radix(start_s, 16) else {
            continue;
        };
        let Ok(end) = u64::from_str_radix(end_s, 16) else {
            continue;
        };
        let pathname = parts.nth(3).unwrap_or("");
        let state = if pathname.is_empty() {
            "ANON".to_string()
        } else if pathname.starts_with('[') {
            pathname.to_string()
        } else {
            "FILE".to_string()
        };
        regions.push(MemoryRegion {
            start,
            end,
            protect: perms.to_string(),
            state,
        });
    }
    Ok(regions)
}
