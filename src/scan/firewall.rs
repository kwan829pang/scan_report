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

    if looks_like_permissive_policy(snap) {
        findings.push(Finding {
            check: "firewall_rules",
            title: "Permissive firewall posture indicators detected".to_string(),
            detail: "Summary/rules mention default ACCEPT, ALLOW ANY/ANY, or unrestricted inbound. Verify default-deny and least-privilege rules (ASVS V1.14.1 / V1.14.5)."
                .to_string(),
            severity: Severity::High,
            asvs_refs: vec!["V1.14.1", "V1.14.5", "V9.2.2"],
        });
    }

    findings
}

fn looks_like_permissive_policy(snap: &FirewallSnapshot) -> bool {
    let blob = format!("{}\n{}", snap.summary, snap.rules.join("\n")).to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "policy accept",
        "default accept",
        "allow any any",
        "allow   any",
        "action                  allow",
        "dir=in action=allow profile=any",
        "0.0.0.0/0",
        "anywhere",
    ];
    // Require stronger signals than a bare "allow" (common in normal rules).
    MARKERS.iter().any(|m| blob.contains(m))
        || (blob.contains("input") && blob.contains("policy accept"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_default_accept() {
        let snap = FirewallSnapshot {
            summary: "Chain INPUT (policy ACCEPT)".into(),
            enabled: Some(true),
            rules: vec![],
        };
        assert!(looks_like_permissive_policy(&snap));
        let findings = analyze(&snap);
        assert!(findings.iter().any(|f| f.title.contains("Permissive")));
    }
}
