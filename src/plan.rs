use std::fs;
use std::path::Path;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PlanError {
    #[error("failed to read plan file: {0}")]
    Io(#[from] std::io::Error),
    #[error("plan file missing YAML frontmatter delimited by ---")]
    MissingFrontmatter,
    #[error("invalid plan frontmatter: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("unsupported mode '{0}' (expected scan or watch)")]
    InvalidMode(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Scan,
    Watch,
}

impl RunMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scan => "scan",
            Self::Watch => "watch",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CheckFlags {
    #[serde(default = "default_true")]
    pub open_ports: bool,
    #[serde(default = "default_true")]
    pub active_services: bool,
    #[serde(default = "default_true")]
    pub startup_services: bool,
    #[serde(default = "default_true")]
    pub running_applications: bool,
    #[serde(default = "default_true")]
    pub digital_signatures: bool,
    #[serde(default = "default_true")]
    pub firewall_rules: bool,
}

impl Default for CheckFlags {
    fn default() -> Self {
        Self {
            open_ports: true,
            active_services: true,
            startup_services: true,
            running_applications: true,
            digital_signatures: true,
            firewall_rules: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct WatchConfig {
    #[serde(default = "default_true")]
    pub alert_on_new_listen_port: bool,
    #[serde(default = "default_true")]
    pub alert_on_new_process: bool,
    #[serde(default = "default_true")]
    pub alert_on_firewall_change: bool,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            alert_on_new_listen_port: true,
            alert_on_new_process: true,
            alert_on_firewall_change: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct Frontmatter {
    mode: String,
    #[serde(default = "default_interval")]
    interval_secs: u64,
    #[serde(default = "default_output")]
    output: String,
    #[serde(default = "default_asvs_version")]
    asvs_version: String,
    #[serde(default = "default_asvs_level")]
    asvs_level: u8,
    #[serde(default)]
    checks: CheckFlags,
    #[serde(default)]
    watch: WatchConfig,
}

#[derive(Debug, Clone)]
pub struct SecurityPlan {
    pub mode: RunMode,
    pub interval_secs: u64,
    pub output: String,
    pub asvs_version: String,
    pub asvs_level: u8,
    pub checks: CheckFlags,
    pub watch: WatchConfig,
    /// SHA-256 hex of the full plan file (integrity / audit trail).
    pub plan_sha256: String,
}

fn default_true() -> bool {
    true
}

fn default_interval() -> u64 {
    300
}

fn default_output() -> String {
    "security_report.pdf".to_string()
}

fn default_asvs_version() -> String {
    "4.0.3".to_string()
}

fn default_asvs_level() -> u8 {
    2
}

pub fn load_plan(path: &Path) -> Result<SecurityPlan, PlanError> {
    let raw = fs::read_to_string(path)?;
    let plan_sha256 = sha256_hex(raw.as_bytes());
    let (yaml, _body) = split_frontmatter(&raw)?;
    let fm: Frontmatter = serde_yaml::from_str(&yaml)?;
    let mode = match fm.mode.trim().to_ascii_lowercase().as_str() {
        "scan" => RunMode::Scan,
        "watch" => RunMode::Watch,
        other => return Err(PlanError::InvalidMode(other.to_string())),
    };

    Ok(SecurityPlan {
        mode,
        interval_secs: fm.interval_secs.max(1),
        output: fm.output,
        asvs_version: fm.asvs_version,
        asvs_level: fm.asvs_level.clamp(1, 2),
        checks: fm.checks,
        watch: fm.watch,
        plan_sha256,
    })
}

impl CheckFlags {
    /// Names of checks set to false in the plan (empty when all enabled).
    pub fn disabled_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.open_ports {
            out.push("open_ports".into());
        }
        if !self.active_services {
            out.push("active_services".into());
        }
        if !self.startup_services {
            out.push("startup_services".into());
        }
        if !self.running_applications {
            out.push("running_applications".into());
        }
        if !self.digital_signatures {
            out.push("digital_signatures".into());
        }
        if !self.firewall_rules {
            out.push("firewall_rules".into());
        }
        out
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn split_frontmatter(raw: &str) -> Result<(String, String), PlanError> {
    let trimmed = raw.trim_start_matches('\u{feff}');
    let rest = trimmed
        .strip_prefix("---")
        .ok_or(PlanError::MissingFrontmatter)?
        .trim_start_matches(['\r', '\n']);

    let end = rest.find("\n---").ok_or(PlanError::MissingFrontmatter)?;
    let yaml = rest[..end].trim().to_string();
    let after = &rest[end + 4..];
    let body = after.trim_start_matches(['\r', '\n']).to_string();
    Ok((yaml, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_frontmatter() {
        let sample = r#"---
mode: scan
output: out.pdf
checks:
  open_ports: false
---
# Body
"#;
        let (yaml, body) = split_frontmatter(sample).unwrap();
        let fm: Frontmatter = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(fm.mode, "scan");
        assert!(!fm.checks.open_ports);
        assert!(body.starts_with("# Body"));
        assert!(fm.checks.disabled_names().contains(&"open_ports".to_string()));
        assert_eq!(sha256_hex(b"abc").len(), 64);
    }
}
