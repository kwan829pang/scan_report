use chrono::{DateTime, Utc};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub check: &'static str,
    pub title: String,
    pub detail: String,
    pub severity: Severity,
    pub asvs_refs: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListeningPort {
    pub protocol: String,
    pub local_address: String,
    pub port: u16,
    pub pid: Option<u32>,
    pub program_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub user: String,
    pub path: Option<String>,
    /// Authenticode / package trust: Valid, NotSigned, Invalid, NotTrusted, Packaged, Unpackaged, Unknown
    pub signature_status: String,
    /// Signer subject / package publisher when available
    pub publisher: String,
}

#[derive(Debug, Clone)]
pub struct ServiceInfo {
    pub name: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct StartupEntry {
    pub name: String,
    pub source: String,
}

#[derive(Debug, Clone)]
pub struct FirewallSnapshot {
    pub summary: String,
    pub enabled: Option<bool>,
    pub rules: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MemoryInfo {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
}

impl MemoryInfo {
    pub fn usage_percent(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.used_bytes as f64 / self.total_bytes as f64) * 100.0
        }
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let n = bytes as f64;
    if n >= TIB {
        format!("{:.2} TiB", n / TIB)
    } else if n >= GIB {
        format!("{:.2} GiB", n / GIB)
    } else if n >= MIB {
        format!("{:.2} MiB", n / MIB)
    } else if n >= KIB {
        format!("{:.2} KiB", n / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Debug, Clone)]
pub struct DiskVolumeInfo {
    pub name: String,
    pub mount_point: String,
    pub file_system: String,
    pub kind: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl DiskVolumeInfo {
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.available_bytes)
    }

    pub fn usage_percent(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.used_bytes() as f64 / self.total_bytes as f64) * 100.0
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub hostname: String,
    pub os: String,
    pub scanned_at: DateTime<Utc>,
    pub mode: String,
    pub asvs_version: String,
    pub asvs_level: u8,
    /// SHA-256 (hex) of the SecurityPlan.md bytes used for this run.
    pub plan_sha256: String,
    /// Checks explicitly disabled in the plan frontmatter.
    pub disabled_checks: Vec<String>,
    pub memory: Option<MemoryInfo>,
    pub disks: Vec<DiskVolumeInfo>,
    pub listening_ports: Vec<ListeningPort>,
    pub services: Vec<ServiceInfo>,
    pub startup: Vec<StartupEntry>,
    pub processes: Vec<ProcessInfo>,
    pub firewall: Option<FirewallSnapshot>,
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
}

impl ScanReport {
    pub fn severity_counts(&self) -> [(Severity, usize); 5] {
        let mut counts = [
            (Severity::Info, 0),
            (Severity::Low, 0),
            (Severity::Medium, 0),
            (Severity::High, 0),
            (Severity::Critical, 0),
        ];
        for finding in &self.findings {
            match finding.severity {
                Severity::Info => counts[0].1 += 1,
                Severity::Low => counts[1].1 += 1,
                Severity::Medium => counts[2].1 += 1,
                Severity::High => counts[3].1 += 1,
                Severity::Critical => counts[4].1 += 1,
            }
        }
        counts
    }

    pub fn has_high_or_above(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity >= Severity::High)
    }
}
