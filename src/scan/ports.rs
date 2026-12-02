use crate::model::{Finding, ListeningPort, Severity};
use crate::platform;

pub fn collect() -> (Vec<ListeningPort>, Vec<Finding>, Option<String>) {
    match platform::list_listening_ports() {
        Ok(ports) => {
            let findings = analyze(&ports);
            (ports, findings, None)
        }
        Err(e) => (
            Vec::new(),
            Vec::new(),
            Some(format!("open_ports check failed: {e}")),
        ),
    }
}

fn analyze(ports: &[ListeningPort]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for port in ports {
        let wildcard = port.local_address == "0.0.0.0"
            || port.local_address == "::"
            || port.local_address == "*";
        if wildcard && platform::is_sensitive_port(port.port) {
            findings.push(Finding {
                check: "open_ports",
                title: format!(
                    "Sensitive port {}/{} exposed on {}",
                    port.port, port.protocol, port.local_address
                ),
                detail: format!(
                    "Program '{}' (pid {}) is listening on a sensitive/cleartext-admin related port bound to all interfaces.",
                    port.program_name,
                    port.pid.map(|p| p.to_string()).unwrap_or_else(|| "n/a".into())
                ),
                severity: Severity::High,
                asvs_refs: vec!["V9.2.2", "V14.2.2", "V1.14.1"],
            });
        } else if wildcard && port.port < 1024 {
            findings.push(Finding {
                check: "open_ports",
                title: format!(
                    "Privileged port {}/{} bound to {}",
                    port.port, port.protocol, port.local_address
                ),
                detail: format!(
                    "Program '{}' listening on privileged port across all interfaces.",
                    port.program_name
                ),
                severity: Severity::Medium,
                asvs_refs: vec!["V9.1.1", "V14.2.2"],
            });
        }
    }

    findings.push(Finding {
        check: "open_ports",
        title: format!("Listening port inventory ({})", ports.len()),
        detail: "Full listener list is included in the Listening Ports section of this report."
            .to_string(),
        severity: Severity::Info,
        asvs_refs: vec!["V9.2.2", "V14.2.6"],
    });
    findings
}
