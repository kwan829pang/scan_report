# CISSP / CISP Project Security Review

| Field | Value |
|-------|-------|
| Date | 2026-12-10 |
| Target | `security_tool` (scan_report) |
| Role lens | CISSP + CISP |
| Scope | Architecture, control design, data protection, ASVS alignment honesty, residual risk |
| Verdict | **Conditional Pass** — solid host-evidence toolkit; not a full ASVS L1–L2 app assessment |
| Remediation | 2026-12-10 code/docs fixes applied for F1–F9 (see §8) |

---

## 1. Executive summary

`security_tool` is a well-scoped **local-host hardening / telemetry** CLI with four modes (scan, watch, collect, analyst). Design shows intentional secret avoidance (IMDS credentials not fetched, path deny-lists, `.env` gitignore) and clear separation between automated evidence and analyst checklists in `SecurityPlan.md`.

Primary risk is **assurance inflation**: ASVS 4.0.3 L1–L2 branding covers only a thin host slice (ports, services, startup, processes/signatures, firewall). Authentication, session, crypto, API, and app controls remain out of scope. Secondary risks are **report data sensitivity**, **LLM egress of telemetry**, and **shallow automated scoring** (sensitive-port list, firewall enabled-only).

---

## 2. Architecture (evidence)

| Mode | Output | OS | Control intent |
|------|--------|----|----------------|
| Scan | PDF | Win/Linux | Point-in-time ASVS-mapped host findings |
| Watch | PDF + console deltas | Win/Linux | Continuous observation (V7.1.x) |
| Collect | `security_report.txt` Modules A–F | Linux | Telemetry for offline/LLM analysis |
| Analyst | Markdown via Ollama/OpenAI | Win/Linux | Assistive analysis of collect report |

Cohesion is good: `scan/*`, `collect/*`, `analyst/*`, `platform/*` are separated. Plan-driven toggles avoid CLI sprawl.

---

## 3. Findings

### F1 — ASVS scope vs branding (Major / Assurance)

- **Evidence:** `SecurityPlan.md` §7 correctly lists out-of-scope ASVS chapters; README still frames tool as “OWASP ASVS 4.0.3 Level 1–2 aligned.”
- **Impact:** Sign-off tables can be misread as full L1/L2 compliance.
- **CISSP:** Security Assessment & Testing / Governance.
- **CISP:** Assessment scope must match claimed standard level.
- **Action:** Rename claims to “ASVS-mapped **host** controls (partial V1/V7/V9/V10/V14)”; require separate app ASVS evidence before L2 claim.

### F2 — Sensitive-port heuristic incomplete (Medium)

- **Evidence:** `SENSITIVE_PORTS` = FTP/Telnet/SMB/RDP/VNC/DB ports; missing common mgmt/API surfaces (22, 5985/5986, 6443, 9200, 2375, 8500, etc.). Cleartext HTTP (80/8080) not High unless privileged+wildcard.
- **Impact:** False negatives on common exposure.
- **Action:** Expand list + config allowlist/denylist; severity by service class (mgmt, DB, cleartext admin).

### F3 — Report & watch artifacts lack protection controls (Medium–High operational)

- **Evidence:** PDF/txt written to cwd; watch overwrites same path; V7.3.3 is checklist-only.
- **Impact:** Host inventory, sudoers snippets, SSH hardening keys, IAM role ARNs, listeners — usable by an attacker with file read.
- **Action:** Default output under restricted dir; optional redact/hash modes; rotate/archive watch PDFs; document ACL requirements in runbook.

### F4 — Analyst mode telemetry egress (High when remote LLM)

- **Evidence:** Full collect report sent as user message (`analyst/client.rs`); OpenAI path requires API key; no classification gate.
- **Impact:** Cloud LLM receives privileged host evidence; residual prompt-injection risk despite `<untrusted>` tags.
- **Action:** Default/force local Ollama for sensitive hosts; explicit `--allow-remote-llm` + warning; strip/hash high-risk fields before send; TLS verification policy documented.

### F5 — Firewall / baseline analysis shallow (Medium)

- **Evidence:** `firewall.rs` scores enabled/disabled/unknown only; services flag name substrings (`telnet`,`ftp`,`debug`); no approved baseline compare.
- **Impact:** “Firewall enabled” Info finding can mask allow-all inbound.
- **Action:** Parse default-deny posture; baseline YAML for expected listeners/services; alert on deviation.

### F6 — Redaction denylist incomplete (Medium)

- **Evidence:** `collect/redact.rs` denies `.env`, common SSH private keys, AWS credentials, `/proc/*/environ`; metadata-only for shadow/ssh.
- **Gaps:** `*.pem` without “key/private”, GCP/Azure credential files, `service-account.json`, `id_rsa.bak`, Kubernetes tokens under `/var/run/secrets`.
- **Action:** Expand patterns; content-scan for `BEGIN PRIVATE KEY` / `AKIA` before write.

### F7 — Tool integrity & plan trust (Medium)

- **Evidence:** Checks toggled by local `SecurityPlan.md`; binary may resolve plan beside exe; no signature on plan/binary.
- **Impact:** Privileged operator or malware can disable checks and produce a clean PDF.
- **Action:** Embed plan hash in report; warn on disabled checks; optional code-sign release binaries.

### F8 — Watch ops maturity (Low–Medium)

- **Evidence:** Console `[DELTA]` only; process key = `(pid, name)` (noisy); no SIEM/syslog/webhook.
- **Action:** Structured JSON log line; alert on process path/hash; optional webhook.

### F9 — Test / assurance depth (Low)

- **Evidence:** Unit tests for plan frontmatter and redact paths only.
- **Action:** Golden-file tests for port/signature/firewall findings; collect redaction regression suite.

### F10 — CISP / domestic mapping absent (Observation)

- No MLPS / GB/T / classified-system control mapping. Fine for ASVS host lab; insufficient alone for CISP engagement reporting in China regulated contexts.

---

## 4. Positive controls (retain)

| Control | Evidence |
|---------|----------|
| No IMDS secret fetch | `collect/cloud.rs` role name only |
| Prompt-injection fencing | `<untrusted>` + `security.md` |
| Exit `1` on High+ | CI-friendly gate |
| Honest out-of-scope section | `SecurityPlan.md` §7 |
| `.env` not committed | `.gitignore` |
| Collect Linux-gated | Compile-time OS split |

---

## 5. Risk register (summary)

| ID | Severity | Domain | Status |
|----|----------|--------|--------|
| F1 | Major | Governance / Assessment | Open |
| F2 | Medium | Network | Open |
| F3 | Medium–High | Asset / Ops | Open |
| F4 | High (remote LLM) | Data protection | Open |
| F5 | Medium | Network / Config | Open |
| F6 | Medium | Data protection | Open |
| F7 | Medium | Integrity | Open |
| F8 | Low–Medium | Monitoring | Open |
| F9 | Low | Assurance | Open |
| F10 | Info | Compliance mapping | Open |

---

## 6. Recommended roadmap

1. **Now:** Clarify ASVS claim language; document LLM data-handling; expand sensitive ports.
2. **Next:** Baseline comparison; report ACL/redact; plan-hash in PDF; redaction expansion.
3. **Later:** SIEM integration for watch; SBOM for tool; optional CISP/MLPS annex.

---

## 7. Sign-off (reviewer)

| Role | Result | Notes |
|------|--------|-------|
| CISSP/CISP reviewer | Conditional Pass | Suitable for host posture evidence; not full ASVS L2 certification evidence |

---

## 8. Remediation applied (2026-12-10)

| ID | Fix |
|----|-----|
| F1 | README / SecurityPlan / Cargo / prompts: host-mapped ASVS wording |
| F2 | Shared `sensitive_ports` (SSH/WinRM/K8s/ES/Docker/…) + cleartext HTTP Medium |
| F3 | Unix `0600` on PDF/txt/md; PDF V7.3.3 guidance line |
| F4 | Remote LLM blocked unless `--allow-remote-llm` / `LLM_ALLOW_REMOTE`; scrub before send |
| F5 | Firewall permissive-policy heuristics (ACCEPT / ALLOW ANY / 0.0.0.0/0) |
| F6 | Expanded collect path denylist (k8s/GCP/Azure/PEM/SA JSON) |
| F7 | Plan SHA-256 in PDF + Medium finding when checks disabled |
| F8 | Watch `[DELTA_JSON]` structured events; process path in alerts |
| F9 | Unit tests for ports, firewall, redact, scrub, sensitive ports, plan |
| F10 | Deferred (CISP/MLPS annex) — documentation observation only |
