use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;

use super::writer::ReportWriter;

pub fn collect(w: &mut ReportWriter) -> Result<()> {
    w.section("Module B: Packages & Active Processes")?;

    write_packages(w)?;
    write_processes(w)?;
    write_container_runtime(w)?;

    w.blank()?;
    w.flush()?;
    Ok(())
}

fn write_packages(w: &mut ReportWriter) -> Result<()> {
    w.line("--- Installed packages (name + version) ---")?;
    if Path::new("/var/lib/dpkg/status").exists() {
        write_dpkg_packages(w)?;
    } else if Path::new("/lib/apk/db/installed").exists() {
        write_apk_packages(w)?;
    } else if Command::new("rpm")
        .args(["-qa", "--queryformat", "%{NAME} %{VERSION}-%{RELEASE}\n"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        write_rpm_packages(w)?;
    } else {
        w.warn("no supported package database found (dpkg/rpm/apk)")?;
    }
    Ok(())
}

fn write_dpkg_packages(w: &mut ReportWriter) -> Result<()> {
    let text = match fs::read_to_string("/var/lib/dpkg/status") {
        Ok(t) => t,
        Err(e) => {
            w.warn(&format!("cannot read dpkg status: {e}"))?;
            return Ok(());
        }
    };
    let mut name = String::new();
    let mut version = String::new();
    let mut status = String::new();
    let mut count = 0u32;
    for line in text.lines() {
        if line.is_empty() {
            if status.contains("installed") && !name.is_empty() {
                w.line(&format!("{name} {version}"))?;
                count += 1;
            }
            name.clear();
            version.clear();
            status.clear();
            continue;
        }
        if let Some(v) = line.strip_prefix("Package: ") {
            name = v.to_string();
        } else if let Some(v) = line.strip_prefix("Version: ") {
            version = v.to_string();
        } else if let Some(v) = line.strip_prefix("Status: ") {
            status = v.to_string();
        }
    }
    if status.contains("installed") && !name.is_empty() {
        w.line(&format!("{name} {version}"))?;
        count += 1;
    }
    w.kv("package_count", &count.to_string())?;
    Ok(())
}

fn write_rpm_packages(w: &mut ReportWriter) -> Result<()> {
    match Command::new("rpm")
        .args(["-qa", "--queryformat", "%{NAME} %{EPOCH}:%{VERSION}-%{RELEASE}\n"])
        .output()
    {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut count = 0u32;
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                // Normalize "(none):" epoch
                let line = line.replace("(none):", "");
                w.line(&line)?;
                count += 1;
            }
            w.kv("package_count", &count.to_string())?;
        }
        Ok(out) => w.warn(&format!(
            "rpm query failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))?,
        Err(e) => w.warn(&format!("rpm unavailable: {e}"))?,
    }
    Ok(())
}

fn write_apk_packages(w: &mut ReportWriter) -> Result<()> {
    let text = match fs::read_to_string("/lib/apk/db/installed") {
        Ok(t) => t,
        Err(e) => {
            w.warn(&format!("cannot read apk db: {e}"))?;
            return Ok(());
        }
    };
    let mut name = String::new();
    let mut version = String::new();
    let mut count = 0u32;
    for line in text.lines() {
        if line.starts_with('P') && line.len() > 2 && line.as_bytes()[1] == b':' {
            name = line[2..].to_string();
        } else if line.starts_with('V') && line.len() > 2 && line.as_bytes()[1] == b':' {
            version = line[2..].to_string();
        } else if line.is_empty() && !name.is_empty() {
            w.line(&format!("{name} {version}"))?;
            count += 1;
            name.clear();
            version.clear();
        }
    }
    if !name.is_empty() {
        w.line(&format!("{name} {version}"))?;
        count += 1;
    }
    w.kv("package_count", &count.to_string())?;
    Ok(())
}

fn write_processes(w: &mut ReportWriter) -> Result<()> {
    w.line("--- Running processes (PID, exe, argv, eUID/user) ---")?;
    let Ok(entries) = fs::read_dir("/proc") else {
        w.warn("cannot read /proc")?;
        return Ok(());
    };

    let mut pids: Vec<u32> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();

    for pid in pids {
        let base = PathBuf::from(format!("/proc/{pid}"));
        let status = match fs::read_to_string(base.join("status")) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let name = field_from_status(&status, "Name:").unwrap_or_else(|| "?".into());
        let euid = field_from_status(&status, "Uid:")
            .and_then(|u| u.split_whitespace().nth(1).map(str::to_string))
            .unwrap_or_else(|| "?".into());
        let user = resolve_uid(&euid).unwrap_or_else(|| euid.clone());

        let exe = fs::read_link(base.join("exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "unknown".into());

        let cmdline = fs::read(base.join("cmdline"))
            .map(|b| {
                b.split(|c| *c == 0)
                    .filter(|p| !p.is_empty())
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();

        w.line(&format!("pid={pid} euid={euid} user={user} exe={exe}"))?;
        if cmdline.is_empty() {
            w.untrusted("argv", &format!("[{name}]"))?;
        } else {
            w.untrusted("argv", &cmdline)?;
        }
    }
    Ok(())
}

fn field_from_status(status: &str, key: &str) -> Option<String> {
    status.lines().find_map(|line| {
        line.strip_prefix(key)
            .map(|rest| rest.trim().to_string())
    })
}

fn resolve_uid(uid: &str) -> Option<String> {
    let uid: u32 = uid.parse().ok()?;
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 {
            if parts[2].parse::<u32>().ok() == Some(uid) {
                return Some(parts[0].to_string());
            }
        }
    }
    None
}

fn write_container_runtime(w: &mut ReportWriter) -> Result<()> {
    w.line("--- Container runtime exposure ---")?;
    for sock in [
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/run/containerd/containerd.sock",
        "/var/run/containerd/containerd.sock",
    ] {
        let path = Path::new(sock);
        if !path.exists() {
            w.kv(sock, "absent")?;
            continue;
        }
        match fs::metadata(path) {
            Ok(meta) => {
                w.line(&format!(
                    "{sock}: present mode={:o} uid={} gid={}",
                    meta.mode() & 0o7777,
                    meta.uid(),
                    meta.gid()
                ))?;
            }
            Err(e) => w.kv(sock, &format!("present (stat error: {e})"))?,
        }
    }

    // Best-effort container list if docker CLI works
    match Command::new("docker")
        .args(["ps", "--format", "{{.ID}} {{.Image}} {{.Names}} {{.Status}}"])
        .output()
    {
        Ok(out) if out.status.success() => {
            w.line("--- docker ps (readable) ---")?;
            let text = String::from_utf8_lossy(&out.stdout);
            if text.trim().is_empty() {
                w.line("(no containers)")?;
            } else {
                for line in text.lines() {
                    w.untrusted("container", line)?;
                }
            }
        }
        _ => w.line("docker list: unavailable or not permitted")?,
    }

    Ok(())
}
