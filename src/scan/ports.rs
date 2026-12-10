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

fn is_wildcard(addr: &str) -> bool {
    matches!(addr, "0.0.0.0" | "::" | "*")
}

fn analyze(ports: &[ListeningPort]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for port in ports {
        let wildcard = is_wildcard(&port.local_address);
        if wildcard && platform::is_sensitive_port(port.port) {
            findings.push(Finding {
                check: "open_ports",
                title: format!(
                    "Sensitive port {}/{} exposed on {}",
                    port.port, port.protocol, port.local_address
                ),
                detail: format!(
                    "Program '{}' (pid {}) is listening on a sensitive/management/DB related port bound to all interfaces.",
                    port.program_name,
                    port.pid.map(|p| p.to_string()).unwrap_or_else(|| "n/a".into())
                ),
                severity: Severity::High,
                asvs_refs: vec!["V9.2.2", "V14.2.2", "V1.14.1"],
            });
        } else if wildcard && platform::is_cleartext_http_port(port.port) {
            findings.push(Finding {
                check: "open_ports",
                title: format!(
                    "Cleartext HTTP port {}/{} bound to {}",
                    port.port, port.protocol, port.local_address
                ),
                detail: format!(
                    "Program '{}' exposes cleartext HTTP on all interfaces; prefer TLS termination and restricted binds (ASVS V9.1.1).",
                    port.program_name
                ),
                severity: Severity::Medium,
                asvs_refs: vec!["V9.1.1", "V9.2.2", "V14.2.2"],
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_wildcard_ssh_and_http() {
        let ports = vec![
            ListeningPort {
                protocol: "TCP".into(),
                local_address: "0.0.0.0".into(),
                port: 22,
                pid: Some(1),
                program_name: "sshd".into(),
            },
            ListeningPort {
                protocol: "TCP".into(),
                local_address: "0.0.0.0".into(),
                port: 8080,
                pid: Some(2),
                program_name: "app".into(),
            },
        ];
        let findings = analyze(&ports);
        assert!(findings.iter().any(|f| f.severity == Severity::High && f.title.contains("22")));
        assert!(findings
            .iter()
            .any(|f| f.severity == Severity::Medium && f.title.contains("8080")));
    }
}
