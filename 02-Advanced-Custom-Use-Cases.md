# Advanced Custom Use Cases — Beyond Native EDR

Patterns for detection engineers and platform owners extending Falcon beyond default block/prevent/detect — into threat hunting, compliance enforcement, attack surface reduction, and cross-platform correlation.

---

## Scope Boundary

| Native Falcon | This Document |
|---------------|---------------|
| Built-in ML, IOAs, prevention policies | Custom IOAs, LogScale queries, API enrichment |
| Standard detections & RTR | SOAR playbooks, CMDB-driven response |
| Host quarantine / kill process | Workflow automation, data exfiltration controls |

Assumes: Falcon Enterprise or Falcon Complete, API access, optional Falcon LogScale / Falcon Fusion SOAR / third-party SIEM.

---

## 1. Threat Hunting with Event Search & LogScale

### Use Case: Long-Dwell Credential Access Hunt

**Problem:** Built-in detections catch many credential theft patterns; sophisticated actors living off the land for 30+ days may evade initial IOAs.

**Approach:** Scheduled hunt across `ProcessRollup2`, `DnsRequest`, and `AuthenticationId` correlation.

**Falcon Event Search (FQL-style) example:**

```
# LSASS access from non-system processes (Windows)
event_simpleName=ProcessRollup2 FileName=lsass.exe
| ParentBaseFileName!=System
| join type=inner [
    search event_simpleName=ProcessRollup2 TargetProcessId=*
    | rename ContextProcessId as TargetProcessId
  ]
```

**LogScale (HQL) — rare LOLBin → network within 5 min:**

```sql
// Hunt: certutil/regsvr32/rundll32 spawning network within 300s
#event_simpleName=ProcessRollup2
| ParentBaseFileName in ("cmd.exe", "powershell.exe")
| CommandLine=/.*(certutil|rundll32|regsvr32).*/
| join(on=[ComputerName, ContextProcessId], type=left, max=5000) {
    #event_simpleName=NetworkConnectIP4
    | rename ContextProcessId as join_pid
  }
| _timeDiff := NetworkConnectIP4._time - ProcessRollup2._time
| _timeDiff >= 0 AND _timeDiff < 300
| groupBy([ComputerName, CommandLine, RemoteAddressIP4], function=count())
```

**Operationalization:** Hunt hits → review → promote to Custom IOA or scheduled report → SOC daily digest.

---

## 2. CMDB-Driven Dynamic Response

### Use Case: Tier-0 Asset Containment Escalation

**Problem:** Standard detection severity doesn't account for asset criticality. A medium-severity detection on a domain controller warrants faster containment than the same on a dev laptop.

**Architecture:**

```
Falcon Detection Webhook → SOAR/API Gateway → CMDB lookup (ServiceNow/BMC)
    → If criticality=TIER0 AND severity≥Medium → Auto network contain + P1 page
    → If criticality=TIER3 → Standard analyst queue
```

**API workflow (Python pseudocode):**

```python
def handle_detection(detection):
    hostname = detection["device"]["hostname"]
    tier = cmdb.get_criticality(hostname)  # TIER0..TIER4
    sev = detection["max_severity_displayname"]

    if tier == "TIER0" and sev in ("Medium", "High", "Critical"):
        falcon.contain_host(detection["device"]["device_id"])
        pagerduty.trigger(severity=1, summary=f"Tier-0 containment: {hostname}")
        servicenow.create_incident(priority=1, ...)
    else:
        siem.index(detection)
```

**Guardrails:** Human approval for contain on TIER0 in production unless `confidence≥80` and IOA is credential-theft class. Audit every auto-contain.

---

## 3. Software Inventory & Unauthorized Tool Enforcement

### Use Case: Shadow IT / Unauthorized Remote Access Detection

**Problem:** Employees install AnyDesk, ngrok, personal VPN clients. Native prevention may block some; org needs **inventory + policy** tied to approved software list.

**Approach A — Falcon Discover / Application inventory API:**

```bash
# Query installed applications across fleet
curl -X GET "https://api.crowdstrike.com/discover/queries/applications/v1?filter=name:'*AnyDesk*'" \
  -H "Authorization: Bearer $TOKEN"
```

Export weekly → diff against approved list → ticket to asset owner OR trigger RTR uninstall script (with approval).

**Approach B — Custom IOA + host group:**

- IOA detects execution of unapproved RAT binary names
- Assign to `Env/Prod` with **prevent** after 2-week detect-only soak
- Pair with Jamf/SCCM block rules for install path

**Approved software registry (maintain in Git):**

```yaml
# approved-remote-tools.yaml
allowed:
  - name: beyondtrust
    hashes: [sha256:abc...]
  - name: company-vpn
    path: "C:\\Program Files\\CorpVPN\\*"
blocked_categories:
  - consumer_remote_access
  - personal_cloud_sync  # except approved OneDrive instance
```

---

## 4. Data Exfiltration & DLP Adjacent Controls

### Use Case: Sensitive Share Exfil via Cloud Sync / Archive Tools

Falcon is not a full DLP replacement but can enforce **behavioral guardrails**:

| Pattern | Detection Method |
|---------|------------------|
| 7-Zip/RAR bulk archive in user Downloads → upload | Custom IOA: archiver + browser/cloud sync parent chain |
| `rclone` / `azcopy` to unknown endpoints | IOA on binary + NetworkConnect to non-approved IP ranges |
| USB mass storage write after sensitive file access | Device control policies + IOA on `explorer.exe` → USB paths |

**Custom IOA logic (conceptual — Windows):**

```
Parent: outlook.exe OR winword.exe
Child: 7z.exe OR winrar.exe
Within 600s: NetworkConnect to RemoteAddress NOT IN (corp_proxy_ranges)
Action: Detect → escalate to DLP team
```

Integrate with Microsoft Purview / Symantec DLP alerts in SIEM for unified case.

---

## 5. Cloud Workload Protection Patterns

### Use Case: Immutable Infrastructure — Sensor Drift Detection

**Problem:** Auto-scaling groups replace instances; golden AMIs should always have sensor. Drift occurs when someone launches from old AMI.

**AWS Lambda on EventBridge (instance launch):**

```python
def lambda_handler(event, context):
    instance_id = event["detail"]["instance-id"]
    # Wait 15 min for user-data
    time.sleep(900)
    aid = get_aid_from_falcon_by_aws_instance_id(instance_id)
    if not aid:
        sns.publish(TopicArn=ALERT_TOPIC,
                    Message=f"No Falcon sensor on {instance_id}")
        ssm.send_command(..., DocumentName="Install-Falcon")
```

**Azure:** Policy `deployIfNotExists` + daily compliance dashboard in Falcon vs. Azure Resource Graph.

### Use Case: Kubernetes Node & Container Visibility

- Deploy Falcon sensor on **every node** (DaemonSet not a replacement for node sensor)
- Use Falcon Container Security / Image Assessment in CI pipeline
- Block deploy of images with Critical CVEs before prod promotion

```yaml
# CI gate (GitHub Actions concept)
- name: Falcon container scan
  run: |
    falcon-cli image scan --image $IMAGE --policy block-on-critical
```

---

## 6. Identity-Aware Detection

### Use Case: Impossible Travel / Privilege Escalation Correlation

Falcon sees endpoint context; enrich with IdP (Okta/Azure AD) via SIEM:

```
Falcon: RemoteInteractiveLogin (RDP) from IP X
Okta:   Same user authenticated from IP Y (different country) within 10 min
→ Composite alert: CONFIDENCE HIGH — session termination playbook
```

**Endpoint signals to export:**

- `UserLogon` events with `UserName`, `LogonDomain`
- `ProcessRollup2` where `UserName` = service account performing interactive logon (abnormal)

**Custom IOA — service account interactive logon:**

```
UserName matches regex: ^svc-.*
LogonType: Interactive OR RemoteInteractive
Exclude: known jump box host group
Severity: High
```

---

## 7. Compliance & Audit Enforcement

### Use Case: CIS Benchmark Continuous Validation

Map Falcon RTR scripts + scheduled searches to CIS controls:

| CIS Control | Falcon Implementation |
|-------------|----------------------|
| 2.2.x Disable legacy protocols | Scheduled RTR: registry check SMBv1 → report non-compliant hosts |
| 18.9.x Windows Defender (coexistence) | Inventory hosts where legacy AV still running post-cutover |
| 4.x Logging | Verify sensor installed = logging agent present |

**Non-compliance → Intune/SCCM remediate:**

```
Falcon scheduled search (weekly) → hosts missing control
  → API export device IDs
  → SCCM baseline deployment OR Intune proactive remediation
```

### Use Case: PCI / SWIFT Scoped Systems

- Tag: `Compliance/PCI`, `Compliance/SWIFT`
- Dedicated prevention policy (maximum except documented exclusions)
- **No RTR** without dual approval on SWIFT hosts
- Monthly attestation report: sensor version, policy name, last seen, open detections

---

## 8. Deception & Canary Integration

### Use Case: Honeytoken File Access

Place canary documents (`Finance_M&A_Confidential.xlsx`) on file servers. Falcon Custom IOA:

```
FilePath contains \CANARY\
FileWrite OR FileOpen by UserName not in CANARY-IGNORE-GROUP
Severity: Critical
Action: Detect + immediate contain (after pilot)
```

Pair with Active Directory honey accounts — Falcon alerts on logon to `svc-honey-*` anywhere in forest.

---

## 9. M&A & Divestiture

### Use Case: Carve-Out Tenant Migration

| Stage | Action |
|-------|--------|
| Pre-close | Target org in separate CID or child tenant; read-only SOC visibility |
| T-Day | Export host tags, exclusions, custom IOAs to IaC; deploy target CID packages via acquired company's SCCM |
| Post-close 30d | Migrate custom content; decommission source CID sensors on divested assets |
| Data separation | Ensure LogScale/SIEM routing respects legal hold boundaries |

---

## 10. Purple Team & Detection Engineering Lifecycle

```
┌─────────────┐    ┌──────────────┐    ┌─────────────┐    ┌──────────────┐
│ Atomic test │ →  │ Validate in  │ →  │ Custom IOA  │ →  │ Production   │
│ (MITRE ATT&CK)   │ Event Search │    │ detect-only │    │ prevent gate │
└─────────────┘    └──────────────┘    └─────────────┘    └──────────────┘
       ↑                                                        │
       └────────────── Quarterly regression test ◄──────────────┘
```

**ATT&CK coverage map:** Maintain spreadsheet — technique → Falcon native / custom IOA / gap → planned sprint.

Tools: Atomic Red Team, CrowdStrike Falcon Attack simulation (if licensed), internal red team.

---

## 11. Falcon Complete vs. Enterprise Extensions

| Capability | Enterprise Pattern |
|------------|-------------------|
| **Expert OverWatch** | Feed custom IOA FP feedback to OverWatch; ingest their hunting reports into weekly SOC review |
| **Falcon Identity** | Correlate AD attacks with endpoint IOAs |
| **Charlotte AI** | Analyst copilot for investigation summaries — validate outputs before case closure |
| **NG-SIEM / LogScale** | Centralize Falcon + cloud + IdP logs; retention 90–400 days per compliance |

---

## Implementation Priorities

| Priority | Use Case | Effort | Value |
|----------|----------|--------|-------|
| P0 | CMDB-tier containment | Medium | Critical asset protection |
| P0 | Cloud drift detection | Medium | Closes ephemeral gap |
| P1 | Unauthorized RAT inventory | Low | Shadow IT reduction |
| P1 | Service account interactive logon IOA | Low | Privilege abuse |
| P2 | Honeytoken/canary | Medium | High-fidelity signal |
| P2 | CIS compliance RTR | High | Audit readiness |
| P3 | M&A migration playbook | High | Event-driven |

---

*Cross-reference: `03-Custom-IOA-Playbook.md` for rule definitions, `05-Automation-Use-Cases.md` for API/SOAR implementation, `04-SOC-Operational-Guide.md` for analyst response procedures.*
