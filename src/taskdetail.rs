//! Process lineage + resource snapshot (`taskdetail` CLI mode).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::Utc;
use sysinfo::{Pid, ProcessesToUpdate, System, Users};

use crate::io_protect;
use crate::model::format_bytes;
use crate::platform;

const NAME_COL: usize = 16;
const USER_COL: usize = 9;
const BOX_INNER: usize = 74;

#[derive(Debug, Clone)]
struct ProcNode {
    pid: u32,
    name: String,
    ppid: Option<u32>,
    path: Option<String>,
    user: String,
    cpu_pct: f32,
    mem_bytes: u64,
    threads: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Parent,
    Seed,
    Child,
}

impl Role {
    fn label(self) -> &'static str {
        match self {
            Self::Parent => "parent",
            Self::Seed => "seed",
            Self::Child => "child",
        }
    }
}

#[derive(Debug, Clone)]
struct RelatedTree {
    seed: u32,
    /// Ancestors from root → immediate parent (excludes seed).
    ancestors: Vec<u32>,
    /// Direct and nested children (excludes seed), depth-first.
    descendants: Vec<u32>,
}

#[derive(Debug, Clone, Copy)]
struct SubtreeResources {
    cpu_pct: f32,
    mem_bytes: u64,
    threads: u32,
}

/// Run `taskdetail`: resolve by `--pid` or `--name`, print polished tree + resources.
pub fn run(pid: Option<u32>, name: Option<String>, output: Option<&Path>) -> Result<ExitCode> {
    match (pid, name.as_deref()) {
        (Some(_), Some(_)) => bail!("provide either --pid or --name, not both"),
        (None, None) => bail!("provide --pid or --name"),
        _ => {}
    }

    let nodes = snapshot_processes();
    let by_pid: HashMap<u32, ProcNode> = nodes.iter().map(|n| (n.pid, n.clone())).collect();

    let seeds: Vec<u32> = if let Some(pid) = pid {
        if !by_pid.contains_key(&pid) {
            bail!("no process with pid {pid}");
        }
        vec![pid]
    } else {
        let needle = name.as_deref().unwrap().to_ascii_lowercase();
        let mut matches: Vec<u32> = by_pid
            .values()
            .filter(|n| n.name.to_ascii_lowercase().contains(&needle))
            .map(|n| n.pid)
            .collect();
        matches.sort_unstable();
        if matches.is_empty() {
            bail!("no process matching name `{needle}`");
        }
        matches
    };

    let query = if let Some(pid) = pid {
        format!("pid={pid}")
    } else {
        format!("name=\"{}\"", name.as_deref().unwrap())
    };

    let report = format_report(&by_pid, &seeds, &query, &platform::hostname(), Utc::now());
    print!("{report}");

    if let Some(path) = output {
        io_protect::ensure_parent_dir(path)?;
        fs::write(path, &report).with_context(|| format!("write {}", path.display()))?;
        io_protect::protect_report_file(path)?;
        println!("taskdetail written: {}", path.display());
    }

    Ok(ExitCode::SUCCESS)
}

fn snapshot_processes() -> Vec<ProcNode> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    // CPU usage needs a second sample after a short delay.
    thread::sleep(Duration::from_millis(200).max(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL));
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let users = Users::new_with_refreshed_list();
    let mut out = Vec::new();

    for (pid, proc) in sys.processes() {
        // Skip Linux thread tasks so they are not treated as separate processes.
        if proc.thread_kind().is_some() {
            continue;
        }
        let user = proc
            .user_id()
            .and_then(|uid| users.get_user_by_id(uid))
            .map(|u| u.name().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let threads = proc
            .tasks()
            .map(|t| t.len().max(1) as u32)
            .unwrap_or(1);
        out.push(ProcNode {
            pid: pid.as_u32(),
            name: proc.name().to_string_lossy().into_owned(),
            ppid: proc.parent().map(|p: Pid| p.as_u32()),
            path: proc.exe().map(|p| p.to_string_lossy().into_owned()),
            user,
            cpu_pct: proc.cpu_usage(),
            mem_bytes: proc.memory(),
            threads,
        });
    }
    out
}

fn build_related(by_pid: &HashMap<u32, ProcNode>, seed: u32) -> RelatedTree {
    RelatedTree {
        seed,
        ancestors: collect_ancestors(by_pid, seed),
        descendants: collect_descendants(by_pid, seed),
    }
}

fn collect_ancestors(by_pid: &HashMap<u32, ProcNode>, seed: u32) -> Vec<u32> {
    let mut chain = Vec::new();
    let mut seen = HashSet::from([seed]);
    let mut current = by_pid.get(&seed).and_then(|n| n.ppid);
    while let Some(ppid) = current {
        if !seen.insert(ppid) {
            break;
        }
        if !by_pid.contains_key(&ppid) {
            break;
        }
        chain.push(ppid);
        current = by_pid.get(&ppid).and_then(|n| n.ppid);
    }
    chain.reverse(); // root → parent
    chain
}

fn collect_descendants(by_pid: &HashMap<u32, ProcNode>, seed: u32) -> Vec<u32> {
    let mut children_of: HashMap<u32, Vec<u32>> = HashMap::new();
    for node in by_pid.values() {
        if let Some(ppid) = node.ppid {
            children_of.entry(ppid).or_default().push(node.pid);
        }
    }
    for kids in children_of.values_mut() {
        kids.sort_unstable();
    }

    let mut out = Vec::new();
    let mut stack: Vec<u32> = children_of.get(&seed).cloned().unwrap_or_default();
    stack.reverse();
    let mut seen = HashSet::from([seed]);
    while let Some(pid) = stack.pop() {
        if !seen.insert(pid) {
            continue;
        }
        out.push(pid);
        if let Some(kids) = children_of.get(&pid) {
            for &k in kids.iter().rev() {
                stack.push(k);
            }
        }
    }
    out
}

fn rollup_subtree(by_pid: &HashMap<u32, ProcNode>, tree: &RelatedTree) -> SubtreeResources {
    let mut cpu = 0.0f32;
    let mut mem = 0u64;
    let mut thr = 0u32;
    for pid in std::iter::once(tree.seed).chain(tree.descendants.iter().copied()) {
        if let Some(n) = by_pid.get(&pid) {
            cpu += n.cpu_pct;
            mem = mem.saturating_add(n.mem_bytes);
            thr = thr.saturating_add(n.threads);
        }
    }
    SubtreeResources {
        cpu_pct: cpu,
        mem_bytes: mem,
        threads: thr,
    }
}

fn format_report(
    by_pid: &HashMap<u32, ProcNode>,
    seeds: &[u32],
    query: &str,
    hostname: &str,
    now: chrono::DateTime<Utc>,
) -> String {
    let mut out = String::new();
    out.push_str(&format_header(query, seeds.len(), hostname, now));
    out.push('\n');

    for (i, &seed) in seeds.iter().enumerate() {
        if i > 0 {
            out.push_str(&format!("  {}\n\n", "─".repeat(BOX_INNER)));
        }
        let tree = build_related(by_pid, seed);
        out.push_str(&format_match_block(by_pid, &tree));
    }
    out
}

fn format_header(
    query: &str,
    matches: usize,
    hostname: &str,
    now: chrono::DateTime<Utc>,
) -> String {
    let line1 = "taskdetail · process lineage + resources";
    let line2 = format!(
        "query: {query} · matches: {matches} · host: {hostname} · {}",
        now.format("%Y-%m-%d %H:%M UTC")
    );
    format!(
        "╔{}╗\n║  {:<width$}║\n║  {:<width$}║\n╚{}╝\n",
        "═".repeat(BOX_INNER),
        truncate(&line1, BOX_INNER - 2),
        truncate(&line2, BOX_INNER - 2),
        "═".repeat(BOX_INNER),
        width = BOX_INNER - 2
    )
}

fn format_match_block(by_pid: &HashMap<u32, ProcNode>, tree: &RelatedTree) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "  {:<7}  {:>6}  {:<name_w$}  {:<user_w$}  {:>7}  {:>10}  {:>4}\n",
        "ROLE",
        "PID",
        "NAME",
        "USER",
        "CPU%",
        "MEMORY",
        "THR",
        name_w = NAME_COL,
        user_w = USER_COL
    ));
    out.push_str(&format!(
        "  {:<7}  {:>6}  {:<name_w$}  {:<user_w$}  {:>7}  {:>10}  {:>4}\n",
        "──────",
        "──────",
        "─".repeat(NAME_COL),
        "─".repeat(USER_COL),
        "───────",
        "──────────",
        "────",
        name_w = NAME_COL,
        user_w = USER_COL
    ));

    for &pid in &tree.ancestors {
        if let Some(n) = by_pid.get(&pid) {
            out.push_str(&format_row("  ", Role::Parent, n));
        }
    }

    let kids = &tree.descendants;
    if let Some(seed_node) = by_pid.get(&tree.seed) {
        let seed_prefix = if kids.is_empty() { "  " } else { "  ┌─" };
        out.push_str(&format_row(seed_prefix, Role::Seed, seed_node));
    }

    for (i, &pid) in kids.iter().enumerate() {
        let last = i + 1 == kids.len();
        let prefix = if last { "  └─" } else { "  │ " };
        if let Some(n) = by_pid.get(&pid) {
            out.push_str(&format_row(prefix, Role::Child, n));
        }
    }

    out.push('\n');
    let seed_path = by_pid
        .get(&tree.seed)
        .and_then(|n| n.path.as_deref())
        .unwrap_or("n/a");
    out.push_str(&format!("  path (seed): {seed_path}\n\n"));

    let related: Vec<u32> = tree
        .ancestors
        .iter()
        .copied()
        .chain(std::iter::once(tree.seed))
        .chain(tree.descendants.iter().copied())
        .collect();
    let rollup = rollup_subtree(by_pid, tree);
    let pid_list = related
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ");

    out.push_str(&format_summary(
        &pid_list,
        &rollup,
        related.len(),
        tree.ancestors.len(),
        tree.descendants.len(),
    ));
    out
}

fn format_row(prefix: &str, role: Role, n: &ProcNode) -> String {
    // prefix takes 2–4 display cells; pad role label into remaining ROLE column width.
    let role_pad = if prefix.chars().count() <= 2 {
        format!("{:<7}", role.label())
    } else {
        // "┌─" / "│ " / "└─" already used 2 cells after the two spaces; keep role tight.
        format!("{:<5}", role.label())
    };
    format!(
        "{prefix}{role_pad}  {:>6}  {:<name_w$}  {:<user_w$}  {:>7.1}  {:>10}  {:>4}\n",
        n.pid,
        truncate(&n.name, NAME_COL),
        truncate(&n.user, USER_COL),
        n.cpu_pct,
        format_bytes(n.mem_bytes),
        n.threads,
        name_w = NAME_COL,
        user_w = USER_COL
    )
}

fn format_summary(
    pid_list: &str,
    rollup: &SubtreeResources,
    related: usize,
    parents: usize,
    children: usize,
) -> String {
    let title = " Summary ";
    let rule_len = BOX_INNER.saturating_sub(2 + title.len());
    let mut out = String::new();
    out.push_str(&format!("┌─{title}{}┐\n", "─".repeat(rule_len)));
    out.push_str(&format_summary_line("related_pids", pid_list));
    out.push_str(&format_summary_line(
        "subtree (seed+kids)",
        &format!(
            "cpu {:.1}% · mem {} · threads {}",
            rollup.cpu_pct,
            format_bytes(rollup.mem_bytes),
            rollup.threads
        ),
    ));
    out.push_str(&format_summary_line(
        "processes",
        &format!("{related} related (1 seed, {parents} parent(s), {children} child(ren))"),
    ));
    out.push_str(&format!("└{}┘\n", "─".repeat(BOX_INNER)));
    out
}

fn format_summary_line(key: &str, value: &str) -> String {
    let dotted = format!("{key} ");
    let dots = ".".repeat(22usize.saturating_sub(dotted.chars().count()).max(3));
    let content = format!("{dotted}{dots} {value}");
    format!("│ {:<width$} │\n", truncate(&content, BOX_INNER - 2), width = BOX_INNER - 2)
}

fn truncate(s: &str, max: usize) -> String {
    let count = s.chars().count();
    if count <= max {
        return s.to_string();
    }
    if max <= 1 {
        return "…".to_string();
    }
    let keep: String = s.chars().take(max - 1).collect();
    format!("{keep}…")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn node(pid: u32, name: &str, ppid: Option<u32>, cpu: f32, mem: u64, thr: u32) -> ProcNode {
        ProcNode {
            pid,
            name: name.to_string(),
            ppid,
            path: Some(format!("/usr/bin/{name}")),
            user: "alice".to_string(),
            cpu_pct: cpu,
            mem_bytes: mem,
            threads: thr,
        }
    }

    fn sample_graph() -> HashMap<u32, ProcNode> {
        // 1 → 1000 → 2100 → 2101
        //                 ↘ 2102
        [
            node(1, "init", None, 0.0, 1024, 1),
            node(1000, "systemd", Some(1), 0.1, 12 * 1024 * 1024, 1),
            node(2100, "chrome", Some(1000), 12.4, 480 * 1024 * 1024, 42),
            node(2101, "chrome", Some(2100), 1.2, 80 * 1024 * 1024, 8),
            node(2102, "chrome", Some(2100), 0.8, 40 * 1024 * 1024, 4),
        ]
        .into_iter()
        .map(|n| (n.pid, n))
        .collect()
    }

    #[test]
    fn ancestors_walk_to_root() {
        let g = sample_graph();
        assert_eq!(collect_ancestors(&g, 2100), vec![1, 1000]);
    }

    #[test]
    fn descendants_depth_first() {
        let g = sample_graph();
        assert_eq!(collect_descendants(&g, 2100), vec![2101, 2102]);
    }

    #[test]
    fn ancestor_cycle_guard() {
        let mut g = sample_graph();
        g.get_mut(&1).unwrap().ppid = Some(2100);
        let a = collect_ancestors(&g, 2100);
        assert!(a.contains(&1000));
        assert!(a.contains(&1));
        assert_eq!(a.len(), 2);
    }

    #[test]
    fn rollup_excludes_ancestors() {
        let g = sample_graph();
        let tree = build_related(&g, 2100);
        let r = rollup_subtree(&g, &tree);
        assert!((r.cpu_pct - 14.4).abs() < 0.01);
        assert_eq!(r.threads, 54);
        assert_eq!(
            r.mem_bytes,
            (480 + 80 + 40) * 1024 * 1024
        );
    }

    #[test]
    fn format_contains_layout_markers() {
        let g = sample_graph();
        let now = Utc.with_ymd_and_hms(2026, 12, 10, 5, 36, 0).unwrap();
        let report = format_report(&g, &[2100], "name=\"chrome\"", "DESKTOP-01", now);
        assert!(report.contains("taskdetail · process lineage + resources"));
        assert!(report.contains("query: name=\"chrome\""));
        assert!(report.contains("DESKTOP-01"));
        assert!(report.contains("seed"));
        assert!(report.contains("parent"));
        assert!(report.contains("child"));
        assert!(report.contains("related_pids"));
        assert!(report.contains("2100"));
        assert!(report.contains("subtree (seed+kids)"));
        assert!(report.contains("path (seed):"));
        assert!(report.contains("╔"));
        assert!(report.contains("Summary"));
    }
}
