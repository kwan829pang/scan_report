use std::collections::HashSet;
use std::path::Path;
use std::thread;
use std::time::Duration;

use anyhow::Result;
use serde_json::json;

use crate::model::ScanReport;
use crate::plan::SecurityPlan;
use crate::report::pdf;
use crate::scan;

pub fn run_watch(plan: &SecurityPlan, output: &Path) -> Result<()> {
    println!(
        "Watch mode started (interval={}s). Ctrl+C to stop. Deltas also emit JSON lines.",
        plan.interval_secs
    );

    let mut previous: Option<ScanReport> = None;
    let mut cycle: u64 = 0;
    loop {
        cycle += 1;
        let report = scan::run_scan(plan);
        if let Some(prev) = previous.as_ref() {
            print_deltas(plan, prev, &report, cycle);
        } else {
            println!(
                "Initial scan complete: {} listeners, {} findings",
                report.listening_ports.len(),
                report.findings.len()
            );
            emit_json(json!({
                "event": "watch_initial",
                "cycle": cycle,
                "hostname": report.hostname,
                "plan_sha256": report.plan_sha256,
                "listeners": report.listening_ports.len(),
                "findings": report.findings.len(),
                "scanned_at": report.scanned_at.to_rfc3339(),
            }));
        }

        pdf::write_pdf(&report, output)?;
        println!(
            "[{}] Report written to {}",
            report.scanned_at.format("%H:%M:%S"),
            output.display()
        );

        previous = Some(report);
        thread::sleep(Duration::from_secs(plan.interval_secs));
    }
}

fn emit_json(value: serde_json::Value) {
    println!("[DELTA_JSON] {value}");
}

fn print_deltas(plan: &SecurityPlan, prev: &ScanReport, curr: &ScanReport, cycle: u64) {
    if plan.watch.alert_on_new_listen_port {
        let prev_keys: HashSet<_> = prev.listening_ports.iter().map(ListeningKey::from).collect();
        let curr_keys: HashSet<_> = curr.listening_ports.iter().map(ListeningKey::from).collect();
        for key in curr_keys.difference(&prev_keys) {
            println!(
                "[DELTA] New listen: {} {}:{} ({})",
                key.protocol, key.addr, key.port, key.program
            );
            emit_json(json!({
                "event": "new_listen",
                "cycle": cycle,
                "protocol": key.protocol,
                "addr": key.addr,
                "port": key.port,
                "program": key.program,
                "scanned_at": curr.scanned_at.to_rfc3339(),
            }));
        }
        for key in prev_keys.difference(&curr_keys) {
            println!(
                "[DELTA] Closed listen: {} {}:{} ({})",
                key.protocol, key.addr, key.port, key.program
            );
            emit_json(json!({
                "event": "closed_listen",
                "cycle": cycle,
                "protocol": key.protocol,
                "addr": key.addr,
                "port": key.port,
                "program": key.program,
                "scanned_at": curr.scanned_at.to_rfc3339(),
            }));
        }
    }

    if plan.watch.alert_on_new_process {
        let prev_keys: HashSet<_> = prev
            .processes
            .iter()
            .map(|p| ProcessKey::from(p))
            .collect();
        let curr_keys: HashSet<_> = curr
            .processes
            .iter()
            .map(|p| ProcessKey::from(p))
            .collect();
        for key in curr_keys.difference(&prev_keys) {
            println!(
                "[DELTA] New process: {} {} path={}",
                key.pid,
                key.name,
                key.path.as_deref().unwrap_or("n/a")
            );
            emit_json(json!({
                "event": "new_process",
                "cycle": cycle,
                "pid": key.pid,
                "name": key.name,
                "path": key.path,
                "scanned_at": curr.scanned_at.to_rfc3339(),
            }));
        }
    }

    if plan.watch.alert_on_firewall_change {
        let prev_fw = prev
            .firewall
            .as_ref()
            .map(|f| (f.enabled, f.summary.clone()));
        let curr_fw = curr
            .firewall
            .as_ref()
            .map(|f| (f.enabled, f.summary.clone()));
        if prev_fw != curr_fw {
            println!("[DELTA] Firewall configuration changed");
            emit_json(json!({
                "event": "firewall_change",
                "cycle": cycle,
                "scanned_at": curr.scanned_at.to_rfc3339(),
            }));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ListeningKey {
    protocol: String,
    addr: String,
    port: u16,
    program: String,
}

impl ListeningKey {
    fn from(p: &crate::model::ListeningPort) -> Self {
        Self {
            protocol: p.protocol.clone(),
            addr: p.local_address.clone(),
            port: p.port,
            program: p.program_name.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProcessKey {
    pid: u32,
    name: String,
    path: Option<String>,
}

impl ProcessKey {
    fn from(p: &crate::model::ProcessInfo) -> Self {
        Self {
            pid: p.pid,
            name: p.name.clone(),
            path: p.path.clone(),
        }
    }
}
