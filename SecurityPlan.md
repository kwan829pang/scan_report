---
# Execution (replaces CLI args)
mode: scan                 # scan = one-off | watch = continuous monitoring
interval_secs: 300         # watch only: seconds between rescans
output: security_report.pdf
asvs_version: "4.0.3"
asvs_level: 2              # target Level 1 or 2 (findings tagged L1/L2)

# Automated local-host checks (true = run)
checks:
  open_ports: true                 # listening TCP/UDP
  active_services: true            # running OS services
  startup_services: true           # autostart / enabled units
  running_applications: true       # process inventory
  digital_signatures: true         # Authenticode / package publisher trust
  firewall_rules: true             # host firewall posture

# Watch-mode sensitivity (ignored when mode=scan)
watch:
  alert_on_new_listen_port: true
  alert_on_new_process: true
  alert_on_firewall_change: true
---

# Security Plan — OWASP ASVS 4.0.3 (host-mapped, partial L1–L2)

> Local-host verification plan for Windows/Linux.
> Automated checks gather **host evidence** mapped to ASVS chapters V1 / V7 / V9 / V10 / V14 only.
> Checkbox items below are the analyst action plan. Mark `[x]` when verified.
> **This tool does not replace a full application ASVS Level 1–2 certification assessment.**

## 0. Engagement

| Field | Value |
|-------|-------|
| Target host | localhost (machine under test) |
| OS | Windows / Linux |
| Target ASVS level | Level 2 **host-mapped subset** (includes Level 1 host items only) |
| Mode | `scan` or `watch` (see frontmatter); process lineage/resources via CLI `taskdetail` |
| Report | path in `output` |

## 1. Automated host checks → ASVS mapping

Enable/disable via frontmatter `checks`. Each run emits findings tagged with these IDs.

| Check key | What is collected | ASVS refs (L1–L2) | Intent |
|-----------|-------------------|-------------------|--------|
| `open_ports` | **Full inventory**: every local LISTEN TCP/UDP with bind address, port, protocol, PID, **program name** | **V9.1.1**, **V9.2.2**, **V14.2.2**, **V1.14.1** | No unexpected cleartext/management listeners; minimize attack surface; trust-boundary exposure |
| `active_services` | Running OS services | **V14.1.3**, **V14.2.2**, **V14.3.2** | Harden runtime; remove unneeded services; no debug/dev services in prod |
| `startup_services` | Enabled/autostart entries | **V14.1.3**, **V10.3.1**, **V10.3.2** | Only approved components start; update/integrity posture awareness |
| `running_applications` | Process list (name, pid, user if available) | **V14.2.1**, **V14.2.2**, **V10.3.2** | Inventory vs expected baseline; spot untrusted/unexpected binaries |
| `digital_signatures` | Per-process signature status + publisher (Windows Authenticode; Linux dpkg/rpm package ownership) | **V10.3.1**, **V10.3.2**, **V14.2.4** | Verify binaries are signed by a trusted vendor / shipped from a trusted package source |
| `firewall_rules` | Host firewall profiles/rules summary | **V1.14.1**, **V1.14.5**, **V9.2.2** | Segregation and isolation; block unauthorized inbound/outbound paths |

### Pass criteria (automated)

- [ ] No unexpected listeners on `0.0.0.0` / `::` for management or cleartext admin protocols
- [ ] No unnecessary running or startup services relative to the approved baseline
- [ ] Firewall enabled for the active profile; default deny (or documented allow-list) for inbound
- [ ] Process inventory reviewed; no unknown high-privilege processes
- [ ] Running binaries have Valid/Packaged signatures; invalid or unexpected publishers investigated
- [ ] Watch mode (if used): deltas reviewed within the monitoring window

---

## 2. V1 Architecture — Configuration / trust boundaries (L2)

Host evidence supports architectural segregation requirements.

- [ ] **V1.14.1 (L2)** Components of differing trust levels are segregated (host firewall / security groups / local rules reviewed via `firewall_rules`)
- [ ] **V1.14.5 (L2)** Sensitive workloads are isolated at the network level (local firewall + bind addresses support isolation claims)
- [ ] **V1.14.6 (L2)** Unsupported/insecure client tech not required on this host baseline (document N/A if server-only)

---

## 3. V7 Error handling & logging — monitoring plan (L1–L2)

Use **watch** mode when continuous observation is required.

- [ ] **V7.1.3 (L2)** Security-relevant host events are observed (new listen ports, new services/processes) via `mode: watch`
- [ ] **V7.1.4 (L2)** Each watch cycle / report includes timestamp and host identity for timeline reconstruction
- [ ] **V7.3.3 (L2)** Generated PDF/reports stored with access controls appropriate to security logs
- [ ] **V7.3.4 (L2)** Host time sync verified (NTP/chrony/Windows Time) so report timestamps are reliable
- [ ] **V7.4.1 (L1)** Scanner errors surface generic operator messages (no secret leakage in stdout/PDF)

---

## 4. V9 Communications (L1–L2)

Driven primarily by `open_ports` (+ analyst follow-up on TLS services).

### Level 1
- [ ] **V9.1.1** Client-facing services use TLS; no silent fallback to cleartext where TLS is required
- [ ] **V9.1.2** Only strong TLS algorithms/ciphers/protocols on identified TLS listeners (manual/tool-assisted follow-up)
- [ ] **V9.1.3** SSLv2/SSLv3/TLS 1.0/1.1 disabled on local TLS services

### Level 2
- [ ] **V9.2.1** Server connections use trusted certificates (or pinned internal CAs)
- [ ] **V9.2.2** Management, monitoring, DB, and API listeners are not exposed in cleartext unexpectedly (`open_ports` evidence)
- [ ] **V9.2.3** External connections carrying sensitive functions are authenticated (document per service)
- [ ] **V9.2.4** Certificate revocation (e.g. OCSP stapling) enabled where applicable

---

## 5. V10 Malicious code / integrity (L1–L2)

Driven by `running_applications`, `digital_signatures`, `startup_services`.

### Level 1
- [ ] **V10.3.1** Auto-update channels (if present) use secure transport and signature checks — note agents found in process/startup lists; `digital_signatures` evidences Authenticode / package trust
- [ ] **V10.3.2** No execution of code from untrusted locations; review unexpected binaries and unsigned/unpackaged publishers in process inventory
- [ ] **V10.3.3** DNS/subdomain takeover exposures N/A for pure host scan unless host runs related services — document

### Level 2
- [ ] **V10.2.1** No unauthorized phone-home agents beyond approved management/EDR (process inventory review)
- [ ] **V10.2.2** No excessive privacy/sensor permission agents unexpected on this role (workstation vs server)

---

## 6. V14 Configuration (L1–L2)

Core of this host hardening plan (`active_services`, `startup_services`, `running_applications`, `firewall_rules`).

### Level 1
- [ ] **V14.2.1** Components observed on host are expected/current relative to patch baseline (inventory from processes/services)
- [ ] **V14.2.2** Unneeded features/services/samples/defaults removed or disabled
- [ ] **V14.3.2** Debug/dev modes and developer consoles not running in production
- [ ] **V14.3.3** Service banners/version disclosure minimized on local listeners (follow-up on identified ports)

### Level 2
- [ ] **V14.1.1** Build/deploy of this host role is repeatable (document config management; scan is verification evidence)
- [ ] **V14.1.3** Server/OS configuration hardened per vendor baseline; scan confirms service/port/firewall posture
- [ ] **V14.1.4** Recovery/rebuild runbook exists; latest scan PDF attached as known-good snapshot
- [ ] **V14.2.4** Third-party agents/packages come from trusted repos (review startup/process publishers via `digital_signatures`)
- [ ] **V14.2.5** Inventory/SBOM of host agents and runtime deps maintained (seed from process/service lists)
- [ ] **V14.2.6** Attack surface reduced; only required ports/services exposed (`open_ports` + firewall)

---

## 7. Out of scope for this tool (still in ASVS L1–L2 apps)

Document as **manual / other tooling** (not automated here):

- V2 Authentication, V3 Session, V4 Access Control, V5 Validation, V6 Cryptography at rest/in app
- V8 Data protection (app/browser storage)
- V11 Business logic, V12 Files (app upload/download), V13 API
- V14.4 / V14.5 HTTP security headers and request-header validation (need HTTP app tests)

- [ ] Confirm out-of-scope chapters are covered by application ASVS testing elsewhere

---

## 8. Mode playbooks

### Scan mode (one-off)
1. Set `mode: scan` and enable required `checks`
2. Run CLI → review PDF findings vs sections 2–6
3. Tick checkboxes; remediate High/Critical; re-scan

### Watch mode (monitoring)
1. Set `mode: watch`, set `interval_secs`, enable `watch.alert_*`
2. Run CLI under an account that can read ports/services/firewall
3. Treat new listen ports / new processes / firewall deltas as security-relevant events (V7.1.3)
4. Periodically archive PDFs as investigation timeline artifacts (V7.1.4)

---

## 9. Sign-off

| Role | Name | Date | ASVS level claimed | Result |
|------|------|------|--------------------|--------|
| Analyst |  |  | L1 / L2 | Pass / Fail / Partial |
| Reviewer |  |  |  |  |
