mod firewall;
mod ports;
mod processes;
mod resources;
mod services;
mod startup;

use chrono::Utc;

use crate::model::ScanReport;
use crate::plan::SecurityPlan;
use crate::platform;

pub fn run_scan(plan: &SecurityPlan) -> ScanReport {
    let (memory, disks) = resources::collect();
    let mut report = ScanReport {
        hostname: platform::hostname(),
        os: platform::os_label(),
        scanned_at: Utc::now(),
        mode: plan.mode.as_str().to_string(),
        asvs_version: plan.asvs_version.clone(),
        asvs_level: plan.asvs_level,
        memory,
        disks,
        listening_ports: Vec::new(),
        services: Vec::new(),
        startup: Vec::new(),
        processes: Vec::new(),
        firewall: None,
        findings: Vec::new(),
        warnings: Vec::new(),
    };

    if plan.checks.open_ports {
        let (ports, findings, warn) = ports::collect();
        report.listening_ports = ports;
        report.findings.extend(findings);
        if let Some(w) = warn {
            report.warnings.push(w);
        }
    }

    if plan.checks.active_services {
        let (services, findings, warn) = services::collect();
        report.services = services;
        report.findings.extend(findings);
        if let Some(w) = warn {
            report.warnings.push(w);
        }
    }

    if plan.checks.startup_services {
        let (startup, findings, warn) = startup::collect();
        report.startup = startup;
        report.findings.extend(findings);
        if let Some(w) = warn {
            report.warnings.push(w);
        }
    }

    if plan.checks.running_applications || plan.checks.digital_signatures {
        let (procs, findings, warn) = processes::collect(
            plan.checks.running_applications,
            plan.checks.digital_signatures,
        );
        report.processes = procs;
        report.findings.extend(findings);
        if let Some(w) = warn {
            report.warnings.push(w);
        }
    }

    if plan.checks.firewall_rules {
        let (fw, findings, warn) = firewall::collect();
        report.firewall = fw;
        report.findings.extend(findings);
        if let Some(w) = warn {
            report.warnings.push(w);
        }
    }

    report
}
