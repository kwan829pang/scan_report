use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use anyhow::Result;

use super::redact;
use super::writer::ReportWriter;

const SUID_ROOTS: &[&str] = &["/usr/bin", "/usr/local/bin", "/bin", "/sbin", "/opt"];

const CRITICAL_FILES: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/root/.ssh/authorized_keys",
];

pub fn collect(w: &mut ReportWriter) -> Result<()> {
    w.section("Module E: Persistence & File Integrity")?;

    write_scheduled_tasks(w)?;
    write_systemd_custom(w)?;
    write_suid_sgid(w)?;
    write_critical_files(w)?;

    w.blank()?;
    w.flush()?;
    Ok(())
}

fn write_scheduled_tasks(w: &mut ReportWriter) -> Result<()> {
    w.line("--- Scheduled tasks ---")?;

    emit_file_untrusted(w, Path::new("/etc/crontab"))?;

    for dir in [
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.hourly",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/var/spool/cron",
        "/var/spool/cron/crontabs",
    ] {
        let path = Path::new(dir);
        if !path.is_dir() {
            continue;
        }
        w.line(&format!("-- {dir} --"))?;
        if let Ok(rd) = fs::read_dir(path) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file() {
                    emit_file_untrusted(w, &p)?;
                }
            }
        }
    }

    w.line("--- Enabled systemd timers ---")?;
    match Command::new("systemctl")
        .args([
            "list-timers",
            "--all",
            "--no-pager",
            "--plain",
        ])
        .output()
    {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with("NEXT") {
                    continue;
                }
                w.untrusted("timer", line)?;
            }
        }
        Ok(out) => w.warn(&format!(
            "systemctl list-timers: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))?,
        Err(e) => w.warn(&format!("systemctl unavailable: {e}"))?,
    }
    Ok(())
}

fn emit_file_untrusted(w: &mut ReportWriter, path: &Path) -> Result<()> {
    if redact::is_denied_path(path) {
        w.line(&format!("{}: skipped (denied content)", path.display()))?;
        return Ok(());
    }
    match fs::read_to_string(path) {
        Ok(text) => {
            w.line(&format!("file: {}", path.display()))?;
            for line in text.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                w.untrusted("cron", t)?;
            }
        }
        Err(e) => w.warn(&format!("cannot read {}: {e}", path.display()))?,
    }
    Ok(())
}

fn write_systemd_custom(w: &mut ReportWriter) -> Result<()> {
    w.line("--- Custom systemd units (/etc/systemd/system) ---")?;
    let root = Path::new("/etc/systemd/system");
    if !root.is_dir() {
        w.warn("/etc/systemd/system absent")?;
        return Ok(());
    }
    walk_units(w, root)?;
    Ok(())
}

fn walk_units(w: &mut ReportWriter, dir: &Path) -> Result<()> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_dir() {
            // skip wants/requires dirs but still scan nested unit dirs lightly
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.ends_with(".wants") || name.ends_with(".requires") {
                continue;
            }
            walk_units(w, &path)?;
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !(name.ends_with(".service") || name.ends_with(".timer")) {
            continue;
        }
        // Prefer enabled units; still record ExecStart from unit file
        match fs::read_to_string(&path) {
            Ok(text) => {
                let mut execs = Vec::new();
                for line in text.lines() {
                    let t = line.trim();
                    if t.starts_with("ExecStart") {
                        execs.push(t.to_string());
                    }
                }
                if !execs.is_empty() {
                    w.line(&format!("unit: {}", path.display()))?;
                    for e in execs {
                        w.untrusted("ExecStart", &e)?;
                    }
                }
            }
            Err(e) => w.warn(&format!("cannot read {}: {e}", path.display()))?,
        }
    }
    Ok(())
}

fn write_suid_sgid(w: &mut ReportWriter) -> Result<()> {
    w.line("--- SUID/SGID binaries ---")?;
    for root in SUID_ROOTS {
        let path = Path::new(root);
        if !path.exists() {
            continue;
        }
        scan_suid(w, path, 0)?;
    }
    Ok(())
}

fn scan_suid(w: &mut ReportWriter, dir: &Path, depth: u32) -> Result<()> {
    if depth > 6 {
        return Ok(());
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            scan_suid(w, &path, depth + 1)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let mode = meta.permissions().mode();
        let suid = mode & 0o4000 != 0;
        let sgid = mode & 0o2000 != 0;
        if suid || sgid {
            w.line(&format!(
                "{} mode={:o} uid={} gid={} flags={}",
                path.display(),
                mode & 0o7777,
                meta.uid(),
                meta.gid(),
                match (suid, sgid) {
                    (true, true) => "SUID,SGID",
                    (true, false) => "SUID",
                    (false, true) => "SGID",
                    _ => "",
                }
            ))?;
        }
    }
    Ok(())
}

fn write_critical_files(w: &mut ReportWriter) -> Result<()> {
    w.line("--- Critical file ownership & mode ---")?;
    for path in CRITICAL_FILES {
        emit_meta(w, Path::new(path))?;
    }
    // home authorized_keys
    if let Ok(rd) = fs::read_dir("/home") {
        for entry in rd.flatten() {
            let ak = entry.path().join(".ssh").join("authorized_keys");
            if ak.exists() {
                emit_meta(w, &ak)?;
            }
        }
    }
    Ok(())
}

fn emit_meta(w: &mut ReportWriter, path: &Path) -> Result<()> {
    if !path.exists() {
        w.kv(&path.display().to_string(), "absent")?;
        return Ok(());
    }
    match fs::metadata(path) {
        Ok(meta) => {
            w.line(&format!(
                "{} owner_uid={} owner_gid={} mode={:o}",
                path.display(),
                meta.uid(),
                meta.gid(),
                meta.mode() & 0o7777
            ))?;
            // Never dump content for shadow / keys — metadata only per spec
            let _ = redact::is_metadata_only(path);
        }
        Err(e) => w.warn(&format!("stat {}: {e}", path.display()))?,
    }
    Ok(())
}
