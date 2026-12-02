use crate::model::{Finding, ServiceInfo, Severity};
use crate::platform;

pub fn collect() -> (Vec<ServiceInfo>, Vec<Finding>, Option<String>) {
    match platform::list_active_services() {
        Ok(services) => {
            let findings = analyze(&services);
            (services, findings, None)
        }
        Err(e) => (
            Vec::new(),
            Vec::new(),
            Some(format!("active_services check failed: {e}")),
        ),
    }
}

fn analyze(services: &[ServiceInfo]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let suspicious = ["telnet", "rsh", "rlogin", "ftp", "debug"];
    for svc in services {
        let lower = svc.name.to_ascii_lowercase();
        if suspicious.iter().any(|s| lower.contains(s)) {
            findings.push(Finding {
                check: "active_services",
                title: format!("Potentially insecure service running: {}", svc.name),
                detail: format!("Service status: {}", svc.status),
                severity: Severity::High,
                asvs_refs: vec!["V14.2.2", "V14.3.2"],
            });
        }
    }
    findings.push(Finding {
        check: "active_services",
        title: format!("Running services inventory ({})", services.len()),
        detail: "Review running services against the approved baseline (V14.1.3 / V14.2.2)."
            .to_string(),
        severity: Severity::Info,
        asvs_refs: vec!["V14.1.3", "V14.2.2"],
    });
    findings
}
