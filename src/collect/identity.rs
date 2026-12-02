use std::fs;
use std::path::Path;

use anyhow::Result;

use super::redact;
use super::writer::ReportWriter;

const PRIV_GROUPS: &[&str] = &["sudo", "wheel", "docker", "lxd", "adm"];

const SSHD_KEYS: &[&str] = &[
    "PermitRootLogin",
    "PasswordAuthentication",
    "PubkeyAuthentication",
    "PermitEmptyPasswords",
    "AllowUsers",
    "AllowGroups",
];

pub fn collect(w: &mut ReportWriter) -> Result<()> {
    w.section("Module D: Identity, Privileges & Access")?;

    write_privileged_accounts(w)?;
    write_privileged_groups(w)?;
    write_sudoers(w)?;
    write_sshd(w)?;

    w.blank()?;
    w.flush()?;
    Ok(())
}

fn write_privileged_accounts(w: &mut ReportWriter) -> Result<()> {
    w.line("--- Privileged / interactive accounts (/etc/passwd) ---")?;
    match fs::read_to_string("/etc/passwd") {
        Ok(text) => {
            for line in text.lines() {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() < 7 {
                    continue;
                }
                let user = parts[0];
                let uid = parts[2];
                let shell = parts[6];
                let uid0 = uid == "0";
                let interactive = !matches!(
                    shell,
                    "/usr/sbin/nologin" | "/sbin/nologin" | "/bin/false" | "/usr/bin/false" | "nologin"
                );
                if uid0 || interactive {
                    w.line(&format!(
                        "user={user} uid={uid} gid={} home={} shell={shell} flags={}",
                        parts[3],
                        parts[5],
                        if uid0 { "uid0" } else { "login_shell" }
                    ))?;
                }
            }
        }
        Err(e) => w.warn(&format!("cannot read /etc/passwd: {e}"))?,
    }
    Ok(())
}

fn write_privileged_groups(w: &mut ReportWriter) -> Result<()> {
    w.line("--- Privileged group membership (/etc/group) ---")?;
    match fs::read_to_string("/etc/group") {
        Ok(text) => {
            for line in text.lines() {
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() < 4 {
                    continue;
                }
                let name = parts[0];
                if PRIV_GROUPS.contains(&name) {
                    w.line(&format!(
                        "group={name} gid={} members={}",
                        parts[2],
                        parts[3]
                    ))?;
                }
            }
        }
        Err(e) => w.warn(&format!("cannot read /etc/group: {e}"))?,
    }
    Ok(())
}

fn write_sudoers(w: &mut ReportWriter) -> Result<()> {
    w.line("--- Dangerous sudo rules ---")?;
    scan_sudoers_file(w, Path::new("/etc/sudoers"))?;
    let drop_in = Path::new("/etc/sudoers.d");
    if drop_in.is_dir() {
        if let Ok(rd) = fs::read_dir(drop_in) {
            for entry in rd.flatten() {
                let path = entry.path();
                if path.is_file() {
                    scan_sudoers_file(w, &path)?;
                }
            }
        }
    }
    Ok(())
}

fn scan_sudoers_file(w: &mut ReportWriter, path: &Path) -> Result<()> {
    if redact::is_denied_path(path) {
        w.line(&format!("{}: skipped (denied)", path.display()))?;
        return Ok(());
    }
    match fs::read_to_string(path) {
        Ok(text) => {
            w.line(&format!("-- {} --", path.display()))?;
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let upper = trimmed.to_ascii_uppercase();
                let interesting = upper.contains("NOPASSWD")
                    || trimmed.contains(" ALL")
                    || trimmed.contains("(ALL)")
                    || trimmed.contains("ALL=");
                if interesting {
                    w.untrusted("sudoers", trimmed)?;
                }
            }
        }
        Err(e) => w.warn(&format!("cannot read {}: {e}", path.display()))?,
    }
    Ok(())
}

fn write_sshd(w: &mut ReportWriter) -> Result<()> {
    w.line("--- SSH daemon hardening ---")?;
    emit_sshd_file(w, Path::new("/etc/ssh/sshd_config"))?;
    let drop = Path::new("/etc/ssh/sshd_config.d");
    if drop.is_dir() {
        if let Ok(rd) = fs::read_dir(drop) {
            let mut paths: Vec<_> = rd.flatten().map(|e| e.path()).collect();
            paths.sort();
            for path in paths {
                if path.is_file() {
                    emit_sshd_file(w, &path)?;
                }
            }
        }
    }
    Ok(())
}

fn emit_sshd_file(w: &mut ReportWriter, path: &Path) -> Result<()> {
    match fs::read_to_string(path) {
        Ok(text) => {
            w.line(&format!("-- {} --", path.display()))?;
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let key = trimmed.split_whitespace().next().unwrap_or("");
                if SSHD_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k)) {
                    w.untrusted("sshd", trimmed)?;
                }
            }
        }
        Err(e) => w.warn(&format!("cannot read {}: {e}", path.display()))?,
    }
    Ok(())
}
