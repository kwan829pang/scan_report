use crate::model::{Finding, Severity, StartupEntry};
use crate::platform;

pub fn collect() -> (Vec<StartupEntry>, Vec<Finding>, Option<String>) {
    match platform::list_startup_entries() {
        Ok(entries) => {
            let findings = analyze(&entries);
            (entries, findings, None)
        }
        Err(e) => (
            Vec::new(),
            Vec::new(),
            Some(format!("startup_services check failed: {e}")),
        ),
    }
}

fn analyze(entries: &[StartupEntry]) -> Vec<Finding> {
    vec![Finding {
        check: "startup_services",
        title: format!("Startup / autostart inventory ({})", entries.len()),
        detail: "Review enabled startup entries for unexpected agents and integrity of update channels."
            .to_string(),
        severity: Severity::Info,
        asvs_refs: vec!["V14.1.3", "V10.3.1", "V10.3.2"],
    }]
}
