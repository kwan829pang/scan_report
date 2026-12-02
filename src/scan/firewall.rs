use crate::model::{Finding, FirewallSnapshot, Severity};
use crate::platform;

pub fn collect() -> (Option<FirewallSnapshot>, Vec<Finding>, Option<String>) {
    match platform::firewall_snapshot() {
        Ok(snap) => {
            let findings = analyze(&snap);
            (Some(snap), findings, None)
        }
        Err(e) => (
            None,
            Vec::new(),
            Some(format!("firewall_rules check failed: {e}")),
        ),
    }
}

fn analyze(snap: &FirewallSnapshot) -> Vec<Finding> {
    let mut findings = Vec::new();
    match snap.enabled {
        Some(false) => findings.push(Finding {
            check: "firewall_rules",
            title: "Host firewall appears disabled".to_string(),
            detail: snap.summary.chars().take(500).collect(),
            severity: Severity::High,
            asvs_refs: vec!["V1.14.1", "V1.14.5", "V9.2.2"],
        }),
        Some(true) => findings.push(Finding {
            check: "firewall_rules",
            title: "Host firewall enabled".to_string(),
            detail: "At least one firewall profile/tool reports an active state.".to_string(),
            severity: Severity::Info,
            asvs_refs: vec!["V1.14.1"],
        }),
        None => findings.push(Finding {
            check: "firewall_rules",
            title: "Firewall state could not be determined".to_string(),
            detail: snap.summary.chars().take(500).collect(),
            severity: Severity::Medium,
            asvs_refs: vec!["V1.14.1"],
        }),
    }
    findings
}
