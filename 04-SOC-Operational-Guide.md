# SOC Operational Guide — CrowdStrike Falcon

Runbooks, triage standards, and shift procedures for Tier 1–3 analysts operating Falcon at enterprise scale (100k+ endpoints, 24×7 coverage, SIEM integration).

---

## SOC Operating Model

### Tier Responsibilities

| Tier | Scope | Falcon Activities |
|------|-------|-------------------|
| **T1** | Alert triage, enrichment, false positive marking | Detections queue, host status, basic timeline |
| **T2** | Investigation, containment recommendation, case ownership | Process tree, RTR (read-only), IOA context, lateral movement |
| **T3** | Deep IR, malware analysis, custom IOA tuning | Full RTR, memory capture, coordination with CSIRT/legal |
| **Threat Intel** | IOC ingestion, actor tracking | Falcon Intel, custom IOC feeds, suppression review |
| **Detection Eng** | IOA lifecycle, prevention tuning | Custom IOA, exclusion governance, purple team |

### Severity Mapping (Org Standard)

Align Falcon severity with ITSM priority:

| Falcon Severity | ITSM Priority | SLA — Acknowledge | SLA — Contain Decision |
|-----------------|---------------|-------------------|------------------------|
| Critical | P1 | 15 min | 30 min |
| High | P2 | 30 min | 2 hours |
| Medium | P3 | 4 hours | 8 hours |
| Low / Info | P4 | 24 hours | Best effort |

**Override:** Any detection on `Criticality/TIER0` host → minimum P2 regardless of Falcon severity.

---

## Shift Handoff Checklist

**Outgoing analyst documents:**

- [ ] Open P1/P2 cases with current status
- [ ] Hosts in network contain — reason and approver
- [ ] Pending RTR sessions or scheduled maintenance exclusions
- [ ] Known FP storm (rule ID, affected host group, detection engineering ticket)
- [ ] Sensor deployment issues affecting visibility (region/cloud)

**Incoming analyst verifies:**

- [ ] Falcon console accessible; SSO working
- [ ] SIEM detection feed flowing (last event <5 min)
- [ ] Queue depth within baseline (+50% → escalate to lead)

---

## Detection Triage Workflow

```
New Detection
     │
     ▼
┌─────────────────┐
│ Auto-enrich     │  CMDB tier, owner, user, geo, recent cases
│ (SOAR/SIEM)     │
└────────┬────────┘
         ▼
    Known FP? ──Yes──► Suppress / IOA exclude ticket → Close
         │ No
         ▼
    Benign admin activity? ──Yes──► Document → Close with reason
         │ No
         ▼
    Scope assessment (single host vs. multi-host)
         │
         ▼
    T1: Assign T2 if High+ OR lateral indicators OR TIER0
         │
         ▼
    T2: Investigate → Contain? → Eradicate → Recover → Close
```

---

## Triage Decision Tree — By Detection Class

### Malware / PUP

| Step | Action |
|------|--------|
| 1 | Confirm prevention blocked vs. detect-only |
| 2 | Review file hash in Falcon + VT/private sandbox |
| 3 | Check prevalence: same hash on other hosts? |
| 4 | If blocked on 1 host | Close as blocked malware; monitor 24h |
| 5 | If executed on server | P2 minimum; RTR process tree; hunt same IOC fleet-wide |
| 6 | If widespread (>5 hosts) | P1; contain unaffected pending scope; IR bridge |

### Credential Access

| Step | Action |
|------|--------|
| 1 | Identify target: LSASS, SAM, NTDS, browser cookies, kubeconfig |
| 2 | User context: human vs. service account vs. SYSTEM |
| 3 | Parent process: office app, script, unknown binary |
| 4 | **Default:** Treat as true positive until proven otherwise |
| 5 | Contain host if prod server and no approved pentest |
| 6 | Force password reset / session revoke via IdP for affected user |
| 7 | Hunt: same TTP on other hosts (Event search 7 days) |

### Lateral Movement

| Step | Action |
|------|--------|
| 1 | Map source → destination (RDP, SMB, WMI, PsExec, WinRM) |
| 2 | Identify initial access host (earliest detection in chain) |
| 3 | Network contain **destination** first if active session; then source |
| 4 | Pull authentication events from SIEM/AD |
| 5 | Escalate T3 if domain admin involved |

### Ransomware Precursors (VSS tampering, mass rename)

| Step | Action |
|------|--------|
| 1 | **Immediate contain** (auto if SOAR configured) |
| 2 | Notify IR manager + backup team |
| 3 | Do NOT reboot — preserve memory if T3 available |
| 4 | Fleet hunt: same parent hash / command line 24h |
| 5 | Verify backups isolated and restorable |

### Custom IOA Alerts

| Step | Action |
|------|--------|
| 1 | Read IOA description — understand intended behavior |
| 2 | Check rule owner and last tune date |
| 3 | Validate against change calendar (DBA, CI/CD, pentest) |
| 4 | FP → detection engineering ticket with full context |
| 5 | TP → follow IOA-specific response in playbook appendix |

---

## Investigation Procedures

### Standard Host Investigation (T2)

1. **Host detail page** — sensor version, policies, tags, last seen
2. **Detection timeline** — sort chronologically; note first malicious event
3. **Process tree** — expand full chain; export JSON for case
4. **Command line** — copy verbatim; decode Base64 offline in sandbox
5. **Network** — outbound connections 24h before detection
6. **User logons** — interactive vs. network; off-hours?
7. **File writes** — persistence locations (Run keys, Scheduled Tasks, services)
8. **Cross-host search** — hash, IP, domain, user (Event search)

### Event Search Templates

```
# Same SHA256 across environment (7 days)
#event_simpleName=ProcessRollup2 SHA256HashData=<hash>

# User activity on host (24h)
#event_simpleName=* UserName=<user> ComputerName=<host>

# RDP inbound to server
#event_simpleName=NetworkReceiveAcceptIP4 RemoteAddressIP4=* LocalPort=3389
```

### Real Time Response (RTR) — Approved Commands

**T2 — Read-only (default):**

| Command | Purpose |
|---------|---------|
| `get process` | Running processes |
| `get service` | Services |
| `get scheduled_tasks` | Persistence |
| `reg query` | Run keys (read) |
| `ls`, `cat` | File listing (avoid sensitive paths without legal) |
| `netstat` | Active connections |

**T3 — Write (dual approval):**

| Command | Purpose |
|---------|---------|
| `kill` | Terminate malicious PID |
| `rm` | Delete malware (after hash logged) |
| `reg delete` | Remove persistence |
| `runscript` | Org-approved PowerShell/batch (from signed repo only) |

**Prohibited without legal/HR:** Accessing user email files, browser history on non-incident hosts, HR investigation hosts without case number.

### Network Contain

| When | When Not |
|------|----------|
| Active C2, ransomware, credential theft on server | Business-critical app with no failover during peak hours (escalate) |
| Lateral movement in progress | Known FP isolation test |
| IR manager / SOAR auto-contain authorized | Contain would break safety systems (OT/medical — use network ACL alternative) |

**Procedure:**

1. Document approver name + ticket
2. **Host management → Contain** (or API)
3. Verify isolation — host cannot reach corp network except Falcon cloud
4. Communicate to asset owner via standard template
5. Release contain only after eradication + T3 sign-off

---

## Case Documentation Standards

Every closed case must include:

```markdown
## Case Summary
- Detection ID(s):
- Host(s): hostname, AID, CMDB tier
- User(s):
- Verdict: True Positive | False Positive | Benign True Positive
- MITRE ATT&CK:
- Root cause:
- Actions taken: contain, kill, quarantine, password reset, reimage
- IOCs: hashes, IPs, domains (for intel feed)
- Follow-up: IOA tune ticket, exclusion ticket (if any), lessons learned
```

---

## False Positive Management

### T1 May Close as FP Without Escalation

- Known CrowdStrike sensor self-update activity
- Approved vulnerability scanner (documented IP + hash)
- Recurring FP with existing suppression ID

### T1 Must Escalate to Detection Engineering

- New IOA pattern affecting >10 hosts/day
- Any FP on TIER0 host
- Prevention block of business-critical app

### Exclusion Request Flow

```
Analyst → Ticket with hash/path + business justification + expiration date
       → Detection Eng review → Security Arch approve (prod exclusions)
       → Implement in exclusion policy (scoped host group)
       → Verify in Falcon within 24h
```

**Never:** Global path exclusions for `C:\Users\*` or entire Program Files trees.

---

## SIEM Integration

### Minimum Fields to Forward

| Field | Use |
|-------|-----|
| `DetectionId`, `CompositeId` | Correlation |
| `Severity`, `Tactic`, `Technique` | Routing |
| `Device.Hostname`, `Device.ExternalIP` | Asset context |
| `UserName`, `Filename`, `SHA256` | Hunt |
| `PatternDispositionDescription` | Blocked vs. detected |

### Correlation Rules (SIEM)

- 3+ medium detections same host in 1h → escalate severity
- Same SHA256 on 5+ hosts in 15m → outbreak playbook
- Falcon detection + IdP impossible travel same user → P1 composite

---

## Escalation Matrix

| Condition | Escalate To | Channel |
|-----------|-------------|---------|
| P1 ransomware / active DA compromise | IR Manager, CISO delegate | Bridge + phone |
| Data breach suspected (PII/PHI) | Legal, Privacy, IR | Secure bridge |
| Nation-state TTP (intel match) | Threat Intel, exec briefing | Per crisis plan |
| Falcon platform outage | Platform team, CrowdStrike support | Major incident |
| RTR failure on critical host | T3 + Platform | Ticket |

---

## Metrics & Reporting

### Daily (automated dashboard)

- New detections by severity
- Mean time to acknowledge (MTTA)
- Open cases by tier
- Hosts in contain
- Reduced functionality sensor count

### Weekly (SOC lead review)

- Top 10 detections by volume
- FP rate by IOA rule
- Containment count + duration
- Sensor coverage vs. CMDB delta

### Monthly (management)

- MITRE coverage gaps
- Mean time to contain (MTTC)
- Repeat infections same host
- Exclusion growth trend (should be flat/down)

---

## Playbook Quick Reference

### P1 — Active Ransomware

1. Contain patient zero + siblings with same IOC (SOAR)
2. Open bridge; assign roles (lead, scribe, comms)
3. Preserve: RTR memory dump if T3 available; do not power off
4. Hunt: Event search file extension renames, vssadmin, bcdedit
5. Verify backup integrity offline
6. Eradicate: reimage preferred over clean-in-place for servers
7. Recovery: restore from clean backup; monitor 72h post-restore

### P2 — Suspicious PowerShell on Server

1. Decode command line; identify download cradle
2. Check parent — scheduled task, SCOM, SCCM, or exploit?
3. Network: C2 IP/domain — block at firewall if confirmed
4. Contain if unknown binary executed
5. Hunt fleet for same script hash

### P3 — Falcon Prevention Block (User Workstation)

1. Confirm with user — expected software install?
2. If legitimate: exclusion ticket with vendor hash
3. If unknown: quarantine file; scan host; close if clean

---

## Tool Access Requirements

| Role | Falcon Permission | RTR | Contain | Exclusions |
|------|-------------------|-----|---------|------------|
| T1 Analyst | Detect read, host read | No | No | No |
| T2 Analyst | Detect write, incident | Read-only RTR | Request via T3 | No |
| T3 / IR | Full investigate | Full RTR | Yes | Recommend only |
| Detection Eng | IOA admin | Yes | Yes | Implement |
| SOC Manager | All read + reports | Yes | Yes | Approve |

---

## Training & Certification Path

| Week | Content |
|------|---------|
| 1 | Falcon console navigation, detection anatomy |
| 2 | Event search, process trees, basic RTR |
| 3 | Case management, ITSM integration, FP handling |
| 4 | Lateral movement hunts, contain/release |
| Ongoing | Monthly threat briefing; quarterly tabletop |

CrowdStrike Falcon Analyst (CFCA) certification recommended for all T2+.

---

*Update runbooks within 48 hours of any major detection engineering change or post-incident lessons learned.*
