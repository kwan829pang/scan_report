mod firewall;
mod ports;
mod processes;
mod resources;
mod services;
mod startup;

use chrono::Utc;

use crate::model::{Finding, ScanReport, Severity};
use crate::plan::SecurityPlan;
use crate::platform;

pub fn run_scan(plan: &SecurityPlan) -> ScanReport {
    let (memory, disks) = resources::collect();
    let disabled_checks = plan.checks.disabled_names();
    let mut report = ScanReport {
        hostname: platform::hostname(),
        os: platform::os_label(),
        scanned_at: Utc::now(),
        mode: plan.mode.as_str().to_string(),
        asvs_version: plan.asvs_version.clone(),
        asvs_level: plan.asvs_level,
        plan_sha256: plan.plan_sha256.clone(),
        disabled_checks: disabled_checks.clone(),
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

    if !disabled_checks.is_empty() {
        report.warnings.push(format!(
            "Plan disables checks: {} — report integrity may be incomplete",
            disabled_checks.join(", ")
        ));
        report.findings.push(Finding {
            check: "plan_integrity",
            title: format!("Disabled checks in plan ({})", disabled_checks.len()),
            detail: format!(
                "The following automated checks were turned off: {}. A clean PDF with disabled checks is not equivalent to a full host audit.",
                disabled_checks.join(", ")
            ),
            severity: Severity::Medium,
            asvs_refs: vec!["V14.1.3", "V7.1.4"],
        });
    }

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
