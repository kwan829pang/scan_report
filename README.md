# security_tool

Local-host security audit CLI for **Windows** and **Linux**.

**Scope (important):** OWASP ASVS 4.0.3 **host-mapped** controls only (partial **V1 / V7 / V9 / V10 / V14**). This is **not** a full application ASVS Level 1–2 certification assessment. Auth, session, crypto-at-rest, API, and business-logic chapters remain out of scope (see `SecurityPlan.md` §7).

## Modes

| Mode | How it starts | OS | Output |
|------|---------------|----|--------|
| **Scan** | Default (no subcommand); `mode: scan` in `SecurityPlan.md` | Windows, Linux | PDF report |
| **Watch** | Default (no subcommand); `mode: watch` in `SecurityPlan.md` | Windows, Linux | PDF rewritten each interval + console deltas |
| **Collect** | `security_tool collect` | **Linux only** | Plain-text telemetry (`security_report.txt`) |
| **Analyst** | `security_tool analyst` | Windows, Linux | Markdown analysis (`analysis_report.md`) |
| **Taskdetail** | `security_tool taskdetail --pid` / `--name` | Windows, Linux | Console process tree + resources (optional file) |
| **Memory** | `security_tool memory` / `memory --heap --pid` | Windows, Linux | Clipboard risk labels (no plaintext) or heap/VMA usage |

- **Scan / Watch** use `SecurityPlan.md` (YAML frontmatter + ASVS body). No `scan`/`watch` CLI subcommands — switch via `mode` in the plan.
- **Collect** streams Modules A–F (`collect_spec.md`) for external LLM analysis. No on-host CVE matching.
- **Analyst** sends a collect report to Ollama or an OpenAI-compatible API (`.env` + optional `security.md`).
- **Taskdetail** shows one process (by PID or name) with parent chain, subprocesses, CPU/memory/threads, and a subtree rollup.
- **Memory** classifies clipboard risk without printing content (clears by default; `--keep` to retain), or with `--heap --pid` prints process memory **usage/region metadata** only (no content dump).

---

## Build

### Windows (PowerShell) — native

```powershell
.\scripts\build-release.ps1
```

Binary: `dist\security_tool-windows-x86_64.exe`

### Windows (PowerShell) — cross-build Linux

Needs `cargo-zigbuild` + Zig:

```powershell
cargo install cargo-zigbuild
.\scripts\build-linux-cross.ps1              # x86_64
.\scripts\build-linux-cross.ps1 -Arch arm64  # aarch64 / AWS Graviton
.\scripts\build-linux-cross.ps1 -Arch both
```

On the target, match the binary to `uname -m` (`x86_64` vs `aarch64`). Wrong arch → `Exec format error`.

### Linux (native or WSL)

```bash
chmod +x scripts/build-release.sh
./scripts/build-release.sh
```

Binary: `dist/security_tool-linux-x86_64`

From Windows with WSL (Rust installed inside WSL):

```powershell
wsl -e bash scripts/build-linux-wsl.sh
```

CI template: `ci/github-build.yml` (move to `.github/workflows/` to enable GitHub Actions).

---

## Running

Examples below use release binaries under `dist/`. After `cargo build --release`, use `./target/release/security_tool` (or `.exe` on Windows) the same way. Ship `SecurityPlan.md` next to the binary (or pass `--plan`).

### 1. Scan mode (one-off ASVS audit)

Set frontmatter in `SecurityPlan.md`:

```yaml
mode: scan
output: security_report.pdf
```

```powershell
# Windows
.\dist\security_tool-windows-x86_64.exe --plan .\dist\SecurityPlan.md
```

```bash
# Linux
./dist/security_tool-linux-x86_64 --plan ./dist/SecurityPlan.md
```

Writes the PDF path from `output` in the plan. Exit `1` if High/Critical findings; `0` if clean/info-only.

### 2. Watch mode (continuous)

Set frontmatter:

```yaml
mode: watch
interval_secs: 300
output: security_report.pdf
watch:
  alert_on_new_listen_port: true
  alert_on_new_process: true
  alert_on_firewall_change: true
```

```powershell
.\dist\security_tool-windows-x86_64.exe --plan .\dist\SecurityPlan.md
```

```bash
./dist/security_tool-linux-x86_64 --plan ./dist/SecurityPlan.md
```

Rescans every `interval_secs`, rewrites the PDF, prints `[DELTA]` alerts. Stop with Ctrl+C.

### 3. Collect mode (Linux telemetry)

```bash
./dist/security_tool-linux-x86_64 collect
./dist/security_tool-linux-x86_64 collect --output ./security_report.txt
```

- **Linux only** (errors on Windows).
- Default output: `security_report.txt`.
- Modules A–F: system/kernel, packages/processes, network/firewall, identity, persistence, cloud IMDS (with secret redaction).
- Does not fetch IAM temporary credentials or embed private keys.

### 4. Analyst mode (LLM analysis)

Needs a collect report plus LLM settings in the working directory:

```bash
cp .env.example .env   # set LLM_PROVIDER / LLM_MODEL / etc.
# optional: ./security.md (system prompt; same directory as .env)

./dist/security_tool-linux-x86_64 analyst --report ./security_report.txt
./dist/security_tool-linux-x86_64 analyst --report ./security_report.txt --output ./analysis_report.md
# Remote LLM (OpenAI-compatible) — explicit opt-in required:
./dist/security_tool-linux-x86_64 analyst --report ./security_report.txt --allow-remote-llm
```

Windows binary works the same if the report file is available:

```powershell
.\dist\security_tool-windows-x86_64.exe analyst --report .\security_report.txt
```

| Variable | Purpose |
|----------|---------|
| `LLM_PROVIDER` | `ollama` (default) or `openai` |
| `LLM_BASE_URL` | API base (Ollama default `http://127.0.0.1:11434/v1`) |
| `LLM_MODEL` | Model name (required) |
| `LLM_API_KEY` | Optional for Ollama; required for `openai` |
| `LLM_ALLOW_REMOTE` | `1`/`true` to allow non-localhost LLM (same as `--allow-remote-llm`) |

Telemetry is scrubbed for common secret patterns before send. Prefer local Ollama on sensitive hosts. Uses `./security.md` when present; otherwise a built-in prompt. Prints analysis to stdout and writes Markdown to `--output` (default `analysis_report.md`). On Unix, report files are set to mode `0600`.

### 5. Taskdetail mode (process lineage + resources)

```powershell
# Windows — by PID or name (exactly one required)
.\dist\security_tool-windows-x86_64.exe taskdetail --pid 1234
.\dist\security_tool-windows-x86_64.exe taskdetail --name chrome
.\dist\security_tool-windows-x86_64.exe taskdetail --name svchost --output .\taskdetail.txt
```

```bash
# Linux
./dist/security_tool-linux-x86_64 taskdetail --pid 1234
./dist/security_tool-linux-x86_64 taskdetail --name nginx
./dist/security_tool-linux-x86_64 taskdetail --name chrome --output ./taskdetail.txt
```

- Expands **parents** to the root and all **descendants**/subprocesses.
- Prints aligned ROLE / PID / NAME / USER / CPU% / MEMORY / THR plus a summary (`related_pids`, subtree resource totals).
- `--name` is a case-insensitive substring; each match gets its own table + summary.
- Optional `--output` writes the same Unicode text (Unix mode `0600`).

### 6. Memory mode (clipboard risk / heap usage)

```powershell
# Windows — clipboard risk (never prints clipboard plaintext; clears unless --keep)
.\dist\security_tool-windows-x86_64.exe memory
.\dist\security_tool-windows-x86_64.exe memory --keep

# Heap / VMA usage for a PID (metadata only), then interactive range usage
.\dist\security_tool-windows-x86_64.exe memory --heap --pid 1234
# Non-interactive range usage (hex START END)
.\dist\security_tool-windows-x86_64.exe memory --heap --pid 1234 --usage 0x7ffe0000 0x7ffe1000
```

```bash
# Linux
./dist/security_tool-linux-x86_64 memory
./dist/security_tool-linux-x86_64 memory --keep
./dist/security_tool-linux-x86_64 memory --heap --pid 1234
./dist/security_tool-linux-x86_64 memory --heap --pid 1234 --usage 0x7ffe0000 0x7ffe1000
```

- Clipboard path reports `status` / `length_chars` / `findings` / `risk` only; exit `1` on medium/high findings.
- `--heap --pid` prints working set + region table, then prompts `heap range (start-end hex, or q):` for overlap/usage detail.
- `--heap --pid --usage START END` skips the prompt and prints range usage for the given hex addresses.
- Does **not** dump clipboard plaintext or process memory bytes/strings.

### Typical Linux workflow (collect → analyst)

```bash
./dist/security_tool-linux-x86_64 collect --output ./security_report.txt
cp .env.example .env   # edit LLM_* 
./dist/security_tool-linux-x86_64 analyst --report ./security_report.txt --output ./analysis_report.md
```

---

## Run notes

- Default plan path is `SecurityPlan.md`. If missing in cwd, the tool also looks beside the executable.
- Each scan/watch PDF embeds **plan SHA-256** and warns if checks are disabled in frontmatter.
- Exit codes: `0` success / clean; `1` High/Critical findings; `2` runtime/config error.
- Prefer Administrator / root for fuller service and firewall coverage.
- Treat PDF/txt/Markdown outputs as sensitive evidence; store under restricted ACLs (V7.3.3).
- Watch mode prints human `[DELTA]` lines and machine-parseable `[DELTA_JSON] {...}` for SIEM/shippers.

## Platform checks (scan / watch)

| Check | Windows | Linux |
|-------|---------|-------|
| Listening ports + program | `netstat` + process map | `/proc/net/*` + inode→PID |
| Active services | `sc query` | `systemctl` |
| Startup | Registry Run keys + Startup folders | systemd enabled + cron/autostart paths |
| Running apps | `sysinfo` | `sysinfo` |
| Digital signatures | Authenticode + publisher CN | dpkg/rpm package ownership |
| Firewall | `netsh advfirewall` | `ufw` / `nft` / `iptables` |
