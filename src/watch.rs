use std::collections::HashSet;
use std::path::Path;
use std::thread;
use std::time::Duration;

use anyhow::Result;

use crate::model::ScanReport;
use crate::plan::SecurityPlan;
use crate::report::pdf;
use crate::scan;

pub fn run_watch(plan: &SecurityPlan, output: &Path) -> Result<()> {
    println!(
        "Watch mode started (interval={}s). Ctrl+C to stop.",
        plan.interval_secs
    );

    let mut previous: Option<ScanReport> = None;
    loop {
        let report = scan::run_scan(plan);
        if let Some(prev) = previous.as_ref() {
            print_deltas(plan, prev, &report);
        } else {
            println!(
                "Initial scan complete: {} listeners, {} findings",
                report.listening_ports.len(),
                report.findings.len()
            );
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

fn print_deltas(plan: &SecurityPlan, prev: &ScanReport, curr: &ScanReport) {
    if plan.watch.alert_on_new_listen_port {
        let prev_keys: HashSet<_> = prev.listening_ports.iter().map(ListeningKey::from).collect();
        let curr_keys: HashSet<_> = curr.listening_ports.iter().map(ListeningKey::from).collect();
        for key in curr_keys.difference(&prev_keys) {
            println!(
                "[DELTA] New listen: {} {}:{} ({})",
                key.protocol, key.addr, key.port, key.program
            );
        }
        for key in prev_keys.difference(&curr_keys) {
            println!(
                "[DELTA] Closed listen: {} {}:{} ({})",
                key.protocol, key.addr, key.port, key.program
            );
        }
    }

    if plan.watch.alert_on_new_process {
        let prev_pids: HashSet<_> = prev.processes.iter().map(|p| (p.pid, p.name.clone())).collect();
        let curr_pids: HashSet<_> = curr.processes.iter().map(|p| (p.pid, p.name.clone())).collect();
        for (pid, name) in curr_pids.difference(&prev_pids) {
            println!("[DELTA] New process: {pid} {name}");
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
