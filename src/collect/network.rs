use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};

use super::writer::ReportWriter;

pub fn collect(w: &mut ReportWriter) -> Result<()> {
    w.section("Module C: Network Exposure & Firewall")?;

    write_sockets(w)?;
    write_firewall(w)?;
    write_dns_routing(w)?;

    w.blank()?;
    w.flush()?;
    Ok(())
}

fn write_sockets(w: &mut ReportWriter) -> Result<()> {
    let inode_to_pid = build_inode_pid_map();
    let names = process_name_map(&inode_to_pid);

    w.line("--- Listening sockets ---")?;
    for (path, proto, listen_only) in [
        ("/proc/net/tcp", "TCP", true),
        ("/proc/net/tcp6", "TCP6", true),
        ("/proc/net/udp", "UDP", false),
        ("/proc/net/udp6", "UDP6", false),
    ] {
        match parse_proc_net(path, proto, listen_only, true, &inode_to_pid, &names) {
            Ok(lines) => {
                for line in lines {
                    w.line(&line)?;
                }
            }
            Err(e) => w.warn(&format!("{path}: {e}"))?,
        }
    }

    w.line("--- Established connections ---")?;
    for (path, proto) in [
        ("/proc/net/tcp", "TCP"),
        ("/proc/net/tcp6", "TCP6"),
    ] {
        match parse_proc_net(path, proto, false, false, &inode_to_pid, &names) {
            Ok(lines) => {
                for line in lines {
                    w.line(&line)?;
                }
            }
            Err(e) => w.warn(&format!("{path} established: {e}"))?,
        }
    }
    Ok(())
}

fn parse_proc_net(
    path: &str,
    protocol: &str,
    listen_only: bool,
    include_udp_bound: bool,
    inode_to_pid: &HashMap<u64, u32>,
    names: &HashMap<u32, String>,
) -> Result<Vec<String>> {
    if !Path::new(path).exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path).with_context(|| format!("read {path}"))?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let st = cols[3];
        let is_listen = st == "0A";
        let is_established = st == "01";
        if listen_only && !is_listen {
            continue;
        }
        if !listen_only && protocol.starts_with("TCP") && !is_established {
            continue;
        }
        let (local, lport) = parse_hex_endpoint(cols[1])?;
        let (remote, rport) = parse_hex_endpoint(cols[2])?;
        if include_udp_bound && protocol.starts_with("UDP") && lport == 0 {
            continue;
        }
        let inode: u64 = cols[9].parse().unwrap_or(0);
        let pid = inode_to_pid.get(&inode).copied();
        let pname = pid
            .and_then(|p| names.get(&p).cloned())
            .unwrap_or_else(|| "unknown".into());
        let pid_s = pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
        if listen_only || protocol.starts_with("UDP") {
            out.push(format!(
                "{protocol} listen {local}:{lport} pid={pid_s} name={pname}"
            ));
        } else {
            out.push(format!(
                "{protocol} established {local}:{lport} -> {remote}:{rport} pid={pid_s} name={pname}"
            ));
        }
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
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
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

fn process_name_map(inode_to_pid: &HashMap<u64, u32>) -> HashMap<u32, String> {
    let mut names = HashMap::new();
    for pid in inode_to_pid.values().copied() {
        if names.contains_key(&pid) {
            continue;
        }
        if let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) {
            if let Some(line) = status.lines().find(|l| l.starts_with("Name:")) {
                let name = line.trim_start_matches("Name:").trim().to_string();
                names.insert(pid, name);
            }
        }
    }
    names
}

fn write_firewall(w: &mut ReportWriter) -> Result<()> {
    w.line("--- Host firewall rules ---")?;

    if let Ok(out) = Command::new("iptables-save").output() {
        if out.status.success() {
            w.line("source: iptables-save")?;
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                w.untrusted("iptables", line)?;
            }
            return Ok(());
        }
    }

    if let Ok(out) = Command::new("nft").args(["list", "ruleset"]).output() {
        if out.status.success() {
            w.line("source: nft list ruleset")?;
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                w.untrusted("nft", line)?;
            }
            return Ok(());
        }
    }

    if let Ok(out) = Command::new("ufw").args(["status", "verbose"]).output() {
        if out.status.success() {
            w.line("source: ufw status verbose")?;
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                w.untrusted("ufw", line)?;
            }
            return Ok(());
        }
    }

    w.warn("firewall tooling unavailable (iptables-save / nft / ufw)")?;
    Ok(())
}

fn write_dns_routing(w: &mut ReportWriter) -> Result<()> {
    w.line("--- DNS & routing ---")?;
    for path in ["/etc/resolv.conf", "/etc/hosts", "/proc/net/route"] {
        w.line(&format!("-- {path} --"))?;
        match fs::read_to_string(path) {
            Ok(text) => {
                for line in text.lines() {
                    if path.ends_with("hosts") || path.ends_with("resolv.conf") {
                        w.untrusted("line", line)?;
                    } else {
                        w.line(line)?;
                    }
                }
            }
            Err(e) => w.warn(&format!("cannot read {path}: {e}"))?,
        }
    }
    Ok(())
}
