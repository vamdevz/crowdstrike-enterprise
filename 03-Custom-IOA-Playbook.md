# Custom IOA Playbook — High-Value Detection Rules

Production-oriented Custom IOA patterns with rule logic, tuning notes, false-positive guidance, and operational context. These go beyond generic "PowerShell bad" examples.

**Convention:** Start every rule in **detect-only** for 14 days minimum. Document owner, ticket, and MITRE mapping in rule description.

---

## IOA Design Principles

1. **Anchor on behavior**, not single static strings — combine process chain + command line + timing where possible.
2. **Scope with host groups** — dev/build servers behave differently from finance workstations.
3. **Use exclusions surgically** — IOA-level exclusion beats global hash exclusion.
4. **Version rules in Git** — export via API; peer review before enable.
5. **Measure:** track `matches/day`, FP rate, MTTR — retire rules with zero value after 90 days.

---

## Rule 1: Golden Ticket / DCSync Precursor — LSASS Dump via Known Tools

| Field | Value |
|-------|-------|
| **MITRE** | T1003.001 (OS Credential Dumping: LSASS Memory) |
| **Platform** | Windows |
| **Severity** | Critical |
| **Host groups** | All except `Env/Dev` build agents with approved security tools |

**Behavior:** Detect credential dump utilities accessing `lsass.exe` or using known dump command patterns.

**Pattern logic:**

```
event: ProcessRollup2
TargetImageFileName: lsass.exe
OR (
  ImageFileName in (procdump.exe, procdump64.exe, nanodump.exe, lsassy.exe, rundll32.exe)
  AND CommandLine matches (?i).*(lsass|comsvcs|MiniDump|sekurlsa|dump::).*
)
OR (
  ImageFileName: taskmgr.exe
  AND CommandLine matches (?i).*create.*dump.*  # Task Manager create dump abuse
)
Exclude:
  ParentImageFileName in (MsSense.exe, CSFalconContainer.exe)  # other EDR if coexistence
  ImageFileName in (approved_pentest_tools_group)  # if red team scheduled
```

**Tuning:**

- Exclude known backup/DR agents after hash verification.
- On jump boxes used by IT, use IOA exclusion for specific service accounts during maintenance windows.

**Response:** Immediate isolation for prod servers; verify against change calendar; if unauthorized → full IR.

---

## Rule 2: OAuth / Device Code Phishing — Browser-Spawned Auth Flow Abuse

| Field | Value |
|-------|-------|
| **MITRE** | T1528 (Steal Application Access Token), T1566 |
| **Platform** | Windows, macOS |
| **Severity** | High |

**Behavior:** User-driven OAuth device-code flows often show `msauth://` or browser opening login.microsoftonline.com with device-code parameters, triggered from script or unusual parent.

**Pattern logic (Windows):**

```
event: ProcessRollup2
ParentImageFileName in (powershell.exe, pwsh.exe, cmd.exe, mshta.exe, wscript.exe)
ChildImageFileName in (chrome.exe, msedge.exe, firefox.exe)
Within 120s CommandLine (parent OR child) matches (?i).*(device.?code|login\.microsoftonline\.com/oauth2/devicecode|msauth://).*
```

**macOS variant:**

```
Parent: osascript, bash, python*
Child:  Google Chrome, Safari, Microsoft Edge
CommandLine matches device code URL patterns
```

**Tuning:** Exclude approved automation testing accounts in `Env/Dev`.

**Response:** Contact user — verify they initiated login; revoke refresh tokens via IdP if suspicious.

---

## Rule 3: Kubernetes Credential Theft — `.kube/config` Access by Non-Admin Process

| Field | Value |
|-------|-------|
| **MITRE** | T1552.001 (Unsecured Credentials) |
| **Platform** | Windows, macOS, Linux |
| **Severity** | High |
| **Host groups** | `Role/K8s-Admin`, `Role/DevOps` |

**Behavior:** Non-kubectl processes reading kubeconfig from user profile or `/etc/kubernetes`.

**Pattern logic:**

```
event: FileOpen OR FileRead
FilePath matches (?i).*(\\\.kube\\config|/\.kube/config|/etc/kubernetes/admin\.conf)
ImageFileName NOT in (kubectl.exe, kubectl, lens.exe, k9s, oc.exe, kubelogin)
Exclude:
  ImageFileName in (backup_agent.exe, approved_gitops_runner)
  UserName matches ^svc-gitops-.*  # if documented
```

**Enhancement:** Join with subsequent `NetworkConnect` to EKS/AKS/GKE API endpoints from same process tree within 300s → bump severity to Critical.

---

## Rule 4: Exchange / OWA Token Theft — Browser Cookie Access from Script

| Field | Value |
|-------|-------|
| **MITRE** | T1539 (Steal Web Session Cookie), T1114 |
| **Platform** | Windows |
| **Severity** | High |

**Behavior:** Attackers use tools like `SharpChrome`, `Havoc`, or custom Python to read Chrome/Edge cookie DB while Outlook Web is in use.

**Pattern logic:**

```
event: FileOpen
FilePath matches (?i).*\\(Google\\Chrome\\User Data|Microsoft\\Edge\\User Data)\\.*\\Cookies
ImageFileName in (powershell.exe, pwsh.exe, python.exe, python3.exe, msbuild.exe)
OR CommandLine matches (?i).*(SharpChrome|CookieMonster|sqlite.*Cookies).*
```

**Tuning:** Exclude forensics/IR tools on designated responder hosts (`Role/IR-Workstation`).

---

## Rule 5: Scheduled Task Persistence — Non-Standard Task Creation Paths

| Field | Value |
|-------|-------|
| **MITRE** | T1053.005 (Scheduled Task) |
| **Platform** | Windows |
| **Severity** | Medium → High on servers |

**Behavior:** `schtasks /create` or `Register-ScheduledTask` from office apps, wscript, or user-writable paths.

**Pattern logic:**

```
event: ProcessRollup2
ImageFileName in (schtasks.exe, powershell.exe, pwsh.exe)
CommandLine matches (?i).*(/create|Register-ScheduledTask|New-ScheduledTask).*
ParentImageFileName in (winword.exe, excel.exe, outlook.exe, wscript.exe, mshta.exe, powershell.exe)
OR CommandLine matches (?i).*(\\Users\\Public\\|\\AppData\\Local\\Temp\\|%TEMP%).*(\.exe|\.dll|\.ps1|\.bat)
```

**Server enhancement:** On `Platform/WinServer`, escalate severity if task runs as SYSTEM or Administrator.

---

## Rule 6: SQL Server xp_cmdshell / OLE Automation Enablement

| Field | Value |
|-------|-------|
| **MITRE** | T1059, T1505.001 (SQL Stored Procedures) |
| **Platform** | Windows Server |
| **Severity** | Critical |
| **Host groups** | `App/SQL`, `Platform/WinServer` |

**Pattern logic:**

```
event: ProcessRollup2
ParentImageFileName: sqlservr.exe
ChildImageFileName in (cmd.exe, powershell.exe, certutil.exe, mshta.exe)
OR CommandLine matches (?i).*(xp_cmdshell|sp_configure.*xp_cmdshell|Ole Automation).*
```

**Tuning:** Exclude known DBA maintenance windows via dynamic exclusion list (API-updated) tied to ServiceNow change tickets.

---

## Rule 7: AWS CLI / Azure CLI Credential Harvest from IMDS on Non-Cloud Host

| Field | Value |
|-------|-------|
| **MITRE** | T1552.005 (Cloud Instance Metadata API) |
| **Platform** | Windows, Linux |
| **Severity** | High |

**Behavior:** On-prem or VDI host curling IMDS `169.254.169.254` — often SSRF payload or stolen cloud tooling.

**Pattern logic:**

```
event: NetworkConnectIP4
RemoteAddressIP4: 169.254.169.254
ImageFileName in (curl.exe, wget, powershell.exe, pwsh.exe, python.exe, aws.exe, az.exe)
Host group NOT in (Cloud/AWS, Cloud/Azure, Cloud/GCP)  # only alert off-cloud
```

**Cloud variant (lateral):** IMDS v1 access from container without metadata hop limit — separate rule on Linux kube nodes.

---

## Rule 8: macOS TCC Bypass Attempt — Sensitive Path Access Post-Exploit

| Field | Value |
|-------|-------|
| **MITRE** | T1548 (Abuse Elevation Control Mechanism) |
| **Platform** | macOS |
| **Severity** | High |

**Pattern logic:**

```
event: ProcessRollup2 OR FileOpen
CommandLine matches (?i).*(TCC\.db|/Library/Application Support/com\.apple\.TCC).*
ImageFileName NOT in (tccutil, approved_mdm_agent)
OR CommandLine matches (?i).*(sqlite3.*TCC|fdesetup changerecovery).*
```

**Requires:** Full Disk Access for sensor (Jamf PPPC profile deployed).

---

## Rule 9: Linux Reverse Shell — Bash FD Redirection Pattern

| Field | Value |
|-------|-------|
| **MITRE** | T1059.004, T1071 |
| **Platform** | Linux |
| **Severity** | Critical |

**Pattern logic:**

```
event: ProcessRollup2
CommandLine matches (?i).*(bash -i >& /dev/tcp/|nc -e|ncat -e|python.*socket.*connect|perl -e.*socket).*
Exclude:
  Host group: Env/Dev AND UserName in (known_test_automation)
  ParentImageFileName: ansible-playbook, puppet, chef-client
```

**Pair with:** NetworkConnect to non-RFC1918 within 60s → auto-escalate in SIEM.

---

## Rule 10: Insider Risk — Mass File Archive Before Resignation Date

| Field | Value |
|-------|-------|
| **MITRE** | T1560 (Archive Collected Data), T1048 (Exfiltration) |
| **Platform** | Windows |
| **Severity** | Medium (context-dependent) |

**Behavior:** High volume archive creation in user profile + USB or cloud sync — correlate with HR offboarding feed if available.

**Pattern logic (Falcon side):**

```
event: ProcessRollup2
ImageFileName in (7z.exe, 7zFM.exe, winrar.exe, tar.exe, powershell.exe)
CommandLine matches (?i).*(Compress-Archive|\.zip|\.7z|\.rar).*
FilePath (from related FileWrite events) count > 500 files in 3600s  # via LogScale join
UserName in (HR-offboarding-watchlist)  # SIEM correlation — IOA fires on archive; SIEM adds HR context
```

**Note:** IOA alone may FP on backup jobs — **require SIEM enrichment** for P1 escalation.

---

## Rule 11: DevOps Pipeline Abuse — Terraform / Ansible Pulling Secrets from Wrong Path

| Field | Value |
|-------|-------|
| **MITRE** | T1552 |
| **Platform** | Linux, Windows |
| **Severity** | High |
| **Host groups** | `Role/CICD-Runner` |

**Pattern logic:**

```
event: FileOpen
FilePath matches (?i).*(id_rsa|\.aws/credentials|\.azure/accessTokens\.json|vault\.txt|\.env\.production)
ImageFileName in (terraform.exe, ansible-playbook, python.exe, node.exe)
UserName NOT in (approved_cicd_svc_accounts)
CommandLine NOT matches (?i).*(-var-file=|ANSIBLE_VAULT).*(approved paths)
```

---

## Rule 12: Ransomware Precursor — VSS / Backup Service Tampering

| Field | Value |
|-------|-------|
| **MITRE** | T1490 (Inhibit System Recovery) |
| **Platform** | Windows |
| **Severity** | Critical |

**Pattern logic:**

```
event: ProcessRollup2
CommandLine matches (?i).*(vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit\s+/set.*recoveryenabled\s+no|Resize-ShadowStorage|DeleteVolumeShadowCopies).*
OR ServiceStop on service names matching (?i)(vss|wbengine|sophos|backup|veeam)
Exclude: ParentImageFileName in (veeam.backup.agent.exe, approved_backup_suite)
```

**Response:** Auto-contain on servers if change ticket absent (SOAR integration).

---

## Rule Management Matrix

| Rule ID | Name | Platform | Prevent After Soak | Owner Team |
|---------|------|----------|-------------------|------------|
| IOA-001 | LSASS Dump Tools | Windows | Yes (prod WS) | Detection Eng |
| IOA-002 | OAuth Device Code | Win/Mac | Detect only | Cloud Identity |
| IOA-003 | Kubeconfig Theft | All | Yes | Platform Sec |
| IOA-004 | Browser Cookie Theft | Windows | Yes | SOC Lead |
| IOA-005 | Suspicious Scheduled Task | Windows | Moderate hosts only | Detection Eng |
| IOA-006 | SQL xp_cmdshell | Win Server | Yes | DBA + Sec |
| IOA-007 | IMDS Off-Cloud | Win/Linux | Detect | Cloud Sec |
| IOA-008 | macOS TCC Bypass | macOS | Detect | Mac admins |
| IOA-009 | Linux Reverse Shell | Linux | Yes | Platform Sec |
| IOA-010 | Insider Archive | Windows | SIEM-gated | Insider Risk |
| IOA-011 | CI Secret Access | Linux/Win | Detect | DevSecOps |
| IOA-012 | VSS Tampering | Windows | Yes + auto-contain | IR |

---

## Testing Checklist (Per Rule)

- [ ] Atomic test or controlled simulation in lab host group
- [ ] Confirm detection appears within 5 min with correct IOA attribution
- [ ] Run 7-day FP review on highest-traffic host group
- [ ] Document exclusion candidates (not applied until validated)
- [ ] SOC runbook updated in `04-SOC-Operational-Guide.md`
- [ ] API export committed to Git
- [ ] Prevent mode approval from detection engineering lead

---

## API Export Pattern (GitOps)

```bash
# Export custom IOA rule groups (illustrative — verify API version in your tenant)
curl -X GET "https://api.crowdstrike.com/ioa/excluded-entities/v1" \
  -H "Authorization: Bearer $TOKEN"

# Store in repo: ioa/rules/IOA-001-lsass-dump.json
# CI: validate JSON schema → deploy to staging CID → promote to prod
```

---

*Review rules quarterly against CrowdStrike release notes — native IOAs may subsume custom rules, allowing retirement and reduced FP surface.*
