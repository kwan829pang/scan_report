use std::collections::HashMap;
use std::process::Command;

use anyhow::{Context, Result};
use sysinfo::System;

use crate::model::{FirewallSnapshot, ListeningPort, ProcessInfo, ServiceInfo, StartupEntry};
use crate::sensitive_ports;

pub fn list_listening_ports() -> Result<Vec<ListeningPort>> {
    let output = Command::new("netstat")
        .args(["-ano", "-p", "tcp"])
        .output()
        .context("failed to run netstat for TCP")?;
    let tcp = String::from_utf8_lossy(&output.stdout);

    let output_udp = Command::new("netstat")
        .args(["-ano", "-p", "udp"])
        .output()
        .context("failed to run netstat for UDP")?;
    let udp = String::from_utf8_lossy(&output_udp.stdout);

    let names = process_name_map();
    let mut ports = Vec::new();
    ports.extend(parse_netstat(&tcp, "TCP", &names, true));
    ports.extend(parse_netstat(&udp, "UDP", &names, false));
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

fn parse_netstat(
    text: &str,
    protocol: &str,
    names: &HashMap<u32, String>,
    require_listen: bool,
) -> Vec<ListeningPort> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with("TCP") && !line.starts_with("UDP") {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        if require_listen {
            let state = cols.get(3).copied().unwrap_or("");
            if !state.eq_ignore_ascii_case("LISTENING") {
                continue;
            }
        }
        let local = cols[1];
        let (addr, port) = match split_endpoint(local) {
            Some(v) => v,
            None => continue,
        };
        let pid_str = cols.last().copied().unwrap_or("0");
        let pid = pid_str.parse::<u32>().ok().filter(|&p| p > 0);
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
    out
}

fn split_endpoint(endpoint: &str) -> Option<(String, u16)> {
    if let Some(rest) = endpoint.strip_prefix('[') {
        let (addr, port_part) = rest.split_once("]:")?;
        let port = port_part.parse().ok()?;
        return Some((addr.to_string(), port));
    }
    let (addr, port_part) = endpoint.rsplit_once(':')?;
    let port = port_part.parse().ok()?;
    Some((addr.to_string(), port))
}

pub fn list_active_services() -> Result<Vec<ServiceInfo>> {
    let output = Command::new("sc")
        .args(["query", "type=", "service", "state=", "all"])
        .output()
        .context("failed to run sc query")?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut services = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_state: Option<String> = None;

    for line in text.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("SERVICE_NAME:") {
            if let (Some(n), Some(s)) = (current_name.take(), current_state.take()) {
                if s.eq_ignore_ascii_case("RUNNING") {
                    services.push(ServiceInfo {
                        name: n,
                        status: s,
                    });
                }
            }
            current_name = Some(name.trim().to_string());
            current_state = None;
        } else if line.starts_with("STATE") {
            // STATE              : 4  RUNNING
            if let Some((_, rhs)) = line.split_once(':') {
                let state = rhs
                    .split_whitespace()
                    .last()
                    .unwrap_or("UNKNOWN")
                    .to_string();
                current_state = Some(state);
            }
        }
    }
    if let (Some(n), Some(s)) = (current_name, current_state) {
        if s.eq_ignore_ascii_case("RUNNING") {
            services.push(ServiceInfo {
                name: n,
                status: s,
            });
        }
    }
    services.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(services)
}

pub fn list_startup_entries() -> Result<Vec<StartupEntry>> {
    let mut entries = Vec::new();
    for (root, path) in [
        (
            "HKLM",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKLM",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
    ] {
        if let Ok(output) = Command::new("reg")
            .args(["query", &format!("{root}\\{path}")])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('H') {
                    continue;
                }
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 {
                    let name = parts[0].to_string();
                    let value = parts[2..].join(" ");
                    entries.push(StartupEntry {
                        name: format!("{name} = {value}"),
                        source: format!("{root}\\{path}"),
                    });
                }
            }
        }
    }

    if let Ok(output) = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "Get-ChildItem -ErrorAction SilentlyContinue \"$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\",\"$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\" | ForEach-Object { $_.FullName }",
        ])
        .output()
    {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let line = line.trim();
            if !line.is_empty() {
                entries.push(StartupEntry {
                    name: line.to_string(),
                    source: "Startup folder".to_string(),
                });
            }
        }
    }

    Ok(entries)
}

pub fn firewall_snapshot() -> Result<FirewallSnapshot> {
    let profiles = Command::new("netsh")
        .args(["advfirewall", "show", "allprofiles"])
        .output()
        .context("failed to run netsh advfirewall show allprofiles")?;
    let summary = String::from_utf8_lossy(&profiles.stdout).trim().to_string();

    let rules_out = Command::new("netsh")
        .args(["advfirewall", "firewall", "show", "rule", "name=all"])
        .output();
    let mut rules = Vec::new();
    if let Ok(out) = rules_out {
        for line in String::from_utf8_lossy(&out.stdout).lines().take(80) {
            let line = line.trim();
            if !line.is_empty() {
                rules.push(line.to_string());
            }
        }
    }

    let enabled = {
        let lower = summary.to_ascii_lowercase();
        let any_on = lower.lines().any(|l| {
            let l = l.trim();
            l.starts_with("state") && l.contains("on")
        });
        let any_off = lower.lines().any(|l| {
            let l = l.trim();
            l.starts_with("state") && l.contains("off")
        });
        if any_on {
            Some(true)
        } else if any_off {
            Some(false)
        } else {
            None
        }
    };

    Ok(FirewallSnapshot {
        summary: if summary.is_empty() {
            "No firewall profile output".to_string()
        } else {
            summary
        },
        enabled,
        rules,
    })
}

pub fn verify_process_signatures(processes: &mut [ProcessInfo]) -> Result<()> {
    use std::collections::HashMap;
    use std::fs;
    use std::io::Write;

    let mut unique_paths: Vec<String> = processes
        .iter()
        .filter_map(|p| p.path.clone())
        .collect();
    unique_paths.sort();
    unique_paths.dedup();
    if unique_paths.is_empty() {
        return Ok(());
    }

    let dir = std::env::temp_dir();
    let list_path = dir.join(format!(
        "security_tool_sig_paths_{}.txt",
        std::process::id()
    ));
    {
        let mut f = fs::File::create(&list_path)
            .context("failed to create temp path list for signature checks")?;
        for p in &unique_paths {
            writeln!(f, "{p}").context("failed writing signature path list")?;
        }
    }

    let list_ps = list_path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$paths = Get-Content -LiteralPath '{list_ps}'; foreach ($p in $paths) {{ if (-not (Test-Path -LiteralPath $p)) {{ Write-Output (\"$p`tUnknown`t\"); continue }}; try {{ $sig = Get-AuthenticodeSignature -LiteralPath $p; $pub = if ($null -ne $sig.SignerCertificate) {{ $sig.SignerCertificate.Subject }} else {{ '' }}; Write-Output (\"$p`t$($sig.Status)`t$pub\") }} catch {{ Write-Output (\"$p`tUnknown`t\") }} }}"
    );

    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .context("failed to run PowerShell Authenticode verification")?;

    let _ = fs::remove_file(&list_path);

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("Authenticode verification failed: {err}");
    }

    let mut cache: HashMap<String, (String, String)> = HashMap::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut parts = line.splitn(3, '\t');
        let path = parts.next().unwrap_or("").to_string();
        let status = parts.next().unwrap_or("Unknown").to_string();
        let publisher = parts.next().unwrap_or("").to_string();
        if !path.is_empty() {
            cache.insert(path, (status, publisher));
        }
    }

    for proc in processes.iter_mut() {
        let Some(path) = proc.path.as_deref() else {
            proc.signature_status = "Unknown".to_string();
            continue;
        };
        if let Some((status, publisher)) = cache.get(path) {
            proc.signature_status = status.clone();
            proc.publisher = shorten_publisher(publisher);
        } else {
            proc.signature_status = "Unknown".to_string();
        }
    }
    Ok(())
}

fn shorten_publisher(subject: &str) -> String {
    for part in subject.split(',') {
        let part = part.trim();
        if let Some(cn) = part
            .strip_prefix("CN=")
            .or_else(|| part.strip_prefix("cn="))
        {
            return cn.trim().to_string();
        }
    }
    if subject.len() > 80 {
        format!("{}…", &subject[..80])
    } else {
        subject.to_string()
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
        "Windows {}",
        System::os_version().unwrap_or_else(|| "unknown".to_string())
    )
}

/// Working-set / private-bytes style summary (query rights only; no content read).
pub fn process_memory_summary(pid: u32) -> Result<crate::platform::ProcessMemorySummary> {
    use crate::platform::ProcessMemorySummary;
    use sysinfo::{Pid, ProcessesToUpdate};
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let name = sys
        .process(Pid::from_u32(pid))
        .map(|p| p.name().to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("pid-{pid}"));

    // SAFETY: OpenProcess/GetProcessMemoryInfo/CloseHandle with limited query rights.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            anyhow::bail!("OpenProcess failed for pid={pid} (missing process or access denied)");
        }
        let mut counters: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let ok = GetProcessMemoryInfo(
            handle,
            &mut counters,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        );
        CloseHandle(handle);
        if ok == 0 {
            anyhow::bail!("GetProcessMemoryInfo failed for pid={pid}");
        }
        Ok(ProcessMemorySummary {
            pid,
            name,
            working_set_bytes: counters.WorkingSetSize as u64,
            virtual_bytes: counters.PagefileUsage as u64,
        })
    }
}

/// Walk VA regions via VirtualQueryEx (metadata only; no ReadProcessMemory).
pub fn list_memory_regions(pid: u32) -> Result<Vec<crate::platform::MemoryRegion>> {
    use crate::platform::MemoryRegion;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_FREE,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION};

    // SAFETY: query-only process handle + VirtualQueryEx region walk.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            anyhow::bail!("OpenProcess failed for pid={pid} (missing process or access denied)");
        }

        let mut regions = Vec::new();
        let mut address: usize = 0;
        loop {
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let got = VirtualQueryEx(
                handle,
                address as *const _,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            if got == 0 {
                break;
            }
            if mbi.State != MEM_FREE {
                let start = mbi.BaseAddress as u64;
                let end = start.saturating_add(mbi.RegionSize as u64);
                regions.push(MemoryRegion {
                    start,
                    end,
                    protect: protect_label(mbi.Protect),
                    state: state_type_label(mbi.State, mbi.Type),
                });
            }
            let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            if next <= address {
                break;
            }
            address = next;
        }
        CloseHandle(handle);
        Ok(regions)
    }
}

fn protect_label(protect: u32) -> String {
    use windows_sys::Win32::System::Memory::{
        PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
        PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
    };
    let base = protect & 0xff;
    match base {
        PAGE_NOACCESS => "---".into(),
        PAGE_READONLY => "r--".into(),
        PAGE_READWRITE => "rw-".into(),
        PAGE_WRITECOPY => "rwc".into(),
        PAGE_EXECUTE => "--x".into(),
        PAGE_EXECUTE_READ => "r-x".into(),
        PAGE_EXECUTE_READWRITE => "rwx".into(),
        PAGE_EXECUTE_WRITECOPY => "rwx".into(),
        0 => "n/a".into(),
        _ => format!("0x{protect:x}"),
    }
}

fn state_type_label(state: u32, ty: u32) -> String {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, MEM_RESERVE,
    };
    let s = if state & MEM_COMMIT != 0 {
        "COMMIT"
    } else if state & MEM_RESERVE != 0 {
        "RESERVE"
    } else {
        "OTHER"
    };
    let t = if ty & MEM_IMAGE != 0 {
        "IMAGE"
    } else if ty & MEM_MAPPED != 0 {
        "MAPPED"
    } else if ty & MEM_PRIVATE != 0 {
        "PRIVATE"
    } else {
        "UNKNOWN"
    };
    format!("{s}/{t}")
}
