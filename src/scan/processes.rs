use crate::model::{Finding, ProcessInfo, Severity};
use crate::platform;
use sysinfo::{ProcessesToUpdate, System, Users};

pub fn collect(
    inventory: bool,
    verify_signatures: bool,
) -> (Vec<ProcessInfo>, Vec<Finding>, Option<String>) {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let users = Users::new_with_refreshed_list();

    let mut processes: Vec<ProcessInfo> = sys
        .processes()
        .iter()
        .map(|(pid, proc)| {
            let user = proc
                .user_id()
                .and_then(|uid| users.get_user_by_id(uid))
                .map(|u| u.name().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let path = proc.exe().map(|p| p.to_string_lossy().into_owned());
            ProcessInfo {
                pid: pid.as_u32(),
                name: proc.name().to_string_lossy().into_owned(),
                user,
                path,
                signature_status: if verify_signatures {
                    "Unknown".to_string()
                } else {
                    String::new()
                },
                publisher: String::new(),
            }
        })
        .collect();
    processes.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));

    let mut warnings = None;
    if verify_signatures {
        if let Err(e) = platform::verify_process_signatures(&mut processes) {
            warnings = Some(format!("digital_signatures check failed: {e}"));
        }
    }

    let mut findings = Vec::new();
    if inventory {
        findings.push(Finding {
            check: "running_applications",
            title: format!("Running process inventory ({})", processes.len()),
            detail: "Compare process list to expected baseline; investigate unknown high-privilege processes."
                .to_string(),
            severity: Severity::Info,
            asvs_refs: vec!["V14.2.1", "V14.2.2", "V10.3.2"],
        });
    }

    if verify_signatures {
        findings.extend(analyze_signatures(&processes));
    }

    (processes, findings, warnings)
}

fn analyze_signatures(processes: &[ProcessInfo]) -> Vec<Finding> {
    let mut unsigned = 0usize;
    let mut invalid = 0usize;
    let mut trusted = 0usize;
    let mut unknown = 0usize;
    let mut detailed = Vec::new();

    for proc in processes {
        let status = proc.signature_status.as_str();
        match status {
            "Valid" | "Packaged" => trusted += 1,
            "NotSigned" | "Unpackaged" => {
                unsigned += 1;
                if should_flag_unsigned(proc) {
                    detailed.push(Finding {
                        check: "digital_signatures",
                        title: format!("Unsigned / unpackaged process: {}", proc.name),
                        detail: format!(
                            "pid {} path={} has no trusted vendor signature (status={}). Review against approved publisher baseline (ASVS V10.3.2 / V14.2.4).",
                            proc.pid,
                            proc.path.as_deref().unwrap_or("n/a"),
                            status
                        ),
                        severity: Severity::Medium,
                        asvs_refs: vec!["V10.3.2", "V14.2.4", "V10.3.1"],
                    });
                }
            }
            "Invalid" | "HashMismatch" | "NotTrusted" | "UnknownError" => {
                invalid += 1;
                detailed.push(Finding {
                    check: "digital_signatures",
                    title: format!("Untrusted signature: {}", proc.name),
                    detail: format!(
                        "pid {} path={} signature_status={} publisher='{}'. Binary may be tampered or signed by an untrusted vendor.",
                        proc.pid,
                        proc.path.as_deref().unwrap_or("n/a"),
                        status,
                        if proc.publisher.is_empty() {
                            "n/a"
                        } else {
                            &proc.publisher
                        }
                    ),
                    severity: Severity::High,
                    asvs_refs: vec!["V10.3.1", "V10.3.2", "V14.2.4"],
                });
            }
            _ => unknown += 1,
        }
    }

    let truncated = detailed.len() > 40;
    let mut findings: Vec<_> = detailed.into_iter().take(40).collect();
    if truncated {
        findings.push(Finding {
            check: "digital_signatures",
            title: "Additional untrusted/unsigned processes truncated".to_string(),
            detail: "Only the first 40 signature findings are listed; review the process table for full coverage."
                .to_string(),
            severity: Severity::Low,
            asvs_refs: vec!["V10.3.2", "V14.2.4"],
        });
    }

    findings.push(Finding {
        check: "digital_signatures",
        title: format!(
            "Digital signature summary (trusted={trusted}, unsigned={unsigned}, invalid={invalid}, unknown={unknown})"
        ),
        detail: "Publisher / signature status is included in the Running Applications section. Treat invalid or unexpected publishers as integrity findings."
            .to_string(),
        severity: Severity::Info,
        asvs_refs: vec!["V10.3.1", "V14.2.4"],
    });
    findings
}

fn should_flag_unsigned(proc: &ProcessInfo) -> bool {
    let Some(path) = proc.path.as_deref() else {
        return false;
    };
    let lower = path.to_ascii_lowercase();
    // Skip kernel / placeholder entries without a real image path
    if lower.is_empty() || lower == "[unknown]" {
        return false;
    }
    // Prefer flagging user-writable / non-system locations; always flag when path is known
    let systemish = lower.starts_with(r"c:\windows\")
        || lower.starts_with("/usr/")
        || lower.starts_with("/bin/")
        || lower.starts_with("/sbin/")
        || lower.starts_with("/lib");
    !systemish
}
