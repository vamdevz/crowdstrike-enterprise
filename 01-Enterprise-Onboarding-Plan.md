# Enterprise Falcon Onboarding — 60–90 Day Program Plan

Phased rollout blueprint for organizations deploying CrowdStrike across **60k–500k+ endpoints** spanning on-prem AD, AWS, Azure, GCP, Windows client/server, macOS, Linux, and mobile (Falcon for Mobile / MDM-integrated).

---

## Executive Summary

| Phase | Duration | Goal | Risk Profile |
|-------|----------|------|--------------|
| **0 — Foundation** | Weeks 1–2 | Tenant design, network, governance, pilot scope | Low |
| **1 — Pilot** | Weeks 3–5 | Validate install, policies, SOC workflow on 500–2k hosts | Low |
| **2 — Coexistence** | Weeks 6–9 | Parallel run with legacy AV/EDR; staged prevention | Medium |
| **3 — Scale** | Weeks 10–13 | Bulk deploy by platform/region; automate via SCCM/Intune/GPO | Medium |
| **4 — Harden** | Weeks 14–16 | Aggressive prevention, custom IOAs, legacy decommission | Medium–High |
| **5 — Steady State** | Weeks 17+ | Full coverage, DR, continuous improvement | Low |

**Principles:** No big-bang cutover · Detect-before-prevent on production · Platform-specific waves · Rollback paths at every gate · Change advisory board (CAB) sign-off per wave.

---

## Pre-Program Requirements

### Stakeholder RACI

| Activity | Security Architecture | Endpoint Ops | Cloud Platform | SOC | GRC/Compliance | CrowdStrike TAM |
|----------|----------------------|--------------|----------------|-----|----------------|-----------------|
| Tenant & CID design | A | C | C | I | I | C |
| Network allowlists | C | A | A | I | I | C |
| SCCM/Intune packages | I | A | I | I | I | C |
| Prevention policy | A | C | I | C | I | C |
| SOC runbooks | C | I | I | A | I | C |
| Legacy AV decommission | C | A | C | C | A | I |

*A = Accountable, R = Responsible (assign in project charter), C = Consulted, I = Informed*

### Inventory Baseline (Week 0)

Before Day 1, produce authoritative counts:

```
Platform          │ On-Prem AD │ AWS │ Azure │ GCP │ VDI │ Mobile │ Total
──────────────────┼────────────┼─────┼───────┼─────┼─────┼────────┼──────
Win Client        │            │     │       │     │     │        │
Win Server        │            │     │       │     │     │        │
macOS             │            │     │       │     │     │        │
Linux (server)    │            │     │       │     │     │        │
Linux (container) │            │     │       │     │     │        │
Mobile (iOS/And)  │     —      │  —  │   —   │  —  │  —  │        │
```

Source systems: CMDB, SCCM, Intune, AWS SSM Inventory, Azure Arc, Jamf, VMware Horizon, MDM consoles.

### Tenant Architecture Decisions

| Decision | Enterprise Recommendation |
|----------|---------------------------|
| **Single vs. multi-CID** | Single CID unless regulatory/regional data residency mandates split (EU vs. US) |
| **Console SSO** | Azure AD / Okta SAML — enforce MFA, conditional access |
| **Provisioning tokens** | Separate tokens per deployment channel (SCCM, Intune, AWS, Azure, break-glass) |
| **Host group taxonomy** | `Env/{Prod\|NonProd\|Dev}` + `Platform/{WinClient\|WinServer\|Mac\|Linux}` + `Region/{...}` + `Cloud/{OnPrem\|AWS\|Azure\|GCP}` |
| **Policy tiers** | `Pilot-DetectOnly` → `Prod-Moderate` → `Prod-Aggressive` → `Server-Hardened` → `VDI-Optimized` |
| **Sensor update rings** | Ring0 (lab) → Ring1 (IT) → Ring2 (10% prod) → Ring3 (full prod) — 7-day soak per ring |

---

## Phase 0: Foundation (Days 1–14)

### Week 1 — Tenant & Network

**Objectives:** Console accessible, SSO live, outbound connectivity validated, downloads available.

| Task | Owner | Deliverable |
|------|-------|-------------|
| Provision Falcon tenant, assign TAM/SE | Security Arch | Tenant URL, CID, support case routing |
| Configure IdP SSO + RBAC roles | IAM | Role matrix mapped to AD groups |
| Publish network requirements to NetOps | NetOps | Firewall/proxy allowlist ticket closed |
| Validate egress from each network zone | Cloud/NetOps | Signed connectivity test report per zone |
| Create API clients (read-only + automation) | Platform | Client ID stored in secrets vault |
| Define tagging standard | Security Arch | Tag schema document (CMDB alignment) |

**Network validation script (run from each zone):**

```powershell
# Windows — run from representative host in each VLAN/VNet
$endpoints = @(
  "ts01-b.cloudsink.net",
  "lfodown01-b.cloudsink.net"
)
foreach ($e in $endpoints) {
  Test-NetConnection $e -Port 443 | Select-Object ComputerName, TcpTestSucceeded
}
```

Document proxy configuration if required:

```bash
# Linux sensor proxy (apply via falconctl in golden image)
/opt/CrowdStrike/falconctl -s --aph=proxy.corp.example.com --app=8080
```

### Week 2 — Packaging & Golden Images

| Platform | Packaging Method | Notes |
|----------|------------------|-------|
| **Windows Client** | SCCM application + Intune Win32 app | Same MSI/exe, different deployment infra |
| **Windows Server** | SCCM + GPO startup script fallback | Exclude DCs until Phase 2 unless approved |
| **macOS** | Jamf PKG + Intune macOS app | Notarization, PPPC profiles for Full Disk Access |
| **Linux RHEL/Ubuntu** | Ansible role + custom repo mirror | RPM/DEB in internal artifact repo |
| **AWS EC2** | User-data + SSM Document + AMI bake | Tag `CrowdStrike=Pending\|Installed` |
| **Azure VM** | VM Extension + Azure Policy + Golden image | Extension: `CrowdStrike.FalconSensor` |
| **GCP** | Startup script + OS Config | |
| **VDI (Citrix/AVD)** | Master image + MCS/Persistent pool strategy | See VDI section |
| **Mobile** | Falcon for Mobile + Intune/Jamf compliance | Requires MDM enrollment |

**Windows silent install template (parameterized):**

```powershell
# Deploy-CSFalcon.ps1 — used by SCCM, Intune, Ansible win module
param(
  [Parameter(Mandatory)][string]$CID,
  [Parameter(Mandatory)][string]$ProvToken,
  [string]$Tags = "Env/NonProd,Cloud/OnPrem"
)
$installer = "$env:TEMP\WindowsSensor.exe"
$args = "/install /quiet CID=$CID ProvToken=$ProvToken GROUPING_TAGS=`"$Tags`""
Start-Process -FilePath $installer -ArgumentList $args -Wait -NoNewWindow
```

**SCCM deployment:**

1. Create application: `CrowdStrike Falcon Sensor`
2. Detection method: Registry `HKLM\SYSTEM\CurrentControlSet\Services\CSFalconService` exists OR file `C:\Program Files\CrowdStrike\CSFalconService.exe`
3. Install command: `Deploy-CSFalcon.ps1` with `-ExecutionPolicy Bypass`
4. Collection hierarchy: Pilot → Regional → All Workstations
5. Deployment type: Required, rerun if failed
6. Maintenance window: Off-hours per region

**Intune Win32 deployment:**

1. Package with [Microsoft Win32 Content Prep Tool](https://github.com/Microsoft/Microsoft-Win32-Content-Prep-Tool)
2. Install command: `powershell.exe -ExecutionPolicy Bypass -File install.ps1`
3. Detection rule: File `CSFalconService.exe` version ≥ target
4. Assignment: Required to dynamic groups (`deviceOSType -eq "Windows"`)
5. Use **assignment filters** for pilot rings before broad rollout

**GPO (fallback / servers without SCCM agent):**

```
Computer Configuration → Policies → Windows Settings → Scripts → Startup
→ \\fileserver\CS\Deploy-CSFalcon.ps1
```

Link to `OU=Servers,OU=Windows` — exclude `OU=Domain Controllers` until approved.

**Azure VM Extension (ARM/Bicep snippet):**

```bicep
resource falconExtension 'Microsoft.Compute/virtualMachines/extensions@2023-03-01' = {
  parent: virtualMachine
  name: 'CrowdStrikeFalconSensor'
  location: location
  properties: {
    publisher: 'CrowdStrike'
    type: 'FalconSensorForWindows'
    typeHandlerVersion: '1.0'
    autoUpgradeMinorVersion: true
    settings: {
      cid: '<CID>'
      provisioningToken: '<TOKEN>'
      groupingTags: 'Env/Prod,Cloud/Azure,Region/EastUS'
    }
  }
}
```

**AWS SSM Document (conceptual steps):**

1. Download sensor to S3 bucket (version-pinned)
2. SSM Run Command: copy + install with CID/ProvToken
3. State Manager association: enforce on tag `Environment=Production`
4. Lambda on EC2 launch (Auto Scaling) for net-new instances

---

## Phase 1: Pilot (Days 15–35)

### Scope

| Cohort | Count | Platforms | Policy |
|--------|-------|-----------|--------|
| Security team workstations | 50–100 | Win + Mac | Detect-only |
| IT ops sandbox | 100–200 | Win Server, Linux | Detect-only |
| Cloud pilot (1 account/subscription) | 200–500 | AWS/Azure Linux + Windows | Detect-only |
| macOS pilot (1 business unit) | 100–300 | Mac | Detect-only |
| Mobile pilot | 50–100 | iOS/Android | Mobile policy |

### Pilot Exit Criteria (Gate 1)

- [ ] ≥99% of pilot hosts reporting (last seen <24h)
- [ ] Zero P1 install failures unresolved >48h
- [ ] SOC triaged ≥20 detections with documented playbook
- [ ] False positive rate documented per platform (<5% target for pilot)
- [ ] Legacy AV coexistence validated (no boot loops, no app crashes on top 20 business apps)
- [ ] RTR tested on Win/Mac/Linux with approval workflow
- [ ] CAB sign-off to proceed to Phase 2

### Pilot Policy Configuration

```
Prevention: DISABLED (detect-only mode)
Sensor update: Ring0 — latest preview on pilot only
Exclusions: None except CrowdStrike + legacy AV self-protection
Custom IOAs: Disabled until Phase 4
```

---

## Phase 2: Coexistence (Days 36–63)

### Legacy EDR/AV Transition Model

```
Week 6-7:  Install Falcon alongside legacy (both active)
Week 7-8:  Legacy AV on-demand scan → disabled; real-time → passive/report-only
Week 8-9:  Legacy real-time OFF; Falcon prevention MODERATE on Ring1 (IT + 10% prod)
Week 9:    Validate app compatibility matrix; expand exclusions only via ticket
```

**Do not** disable legacy AV until Falcon prevention is validated on that host group.

### Wave Schedule (Example — 80k endpoints)

| Wave | Week | Scope | Method | Prevention |
|------|------|-------|--------|------------|
| W1 | 6 | EMEA workstations | SCCM | Detect-only |
| W2 | 7 | AMER workstations | SCCM + Intune | Detect-only |
| W3 | 7 | APAC workstations | SCCM | Detect-only |
| W4 | 8 | AWS prod (auto-scaling) | SSM + user-data | Detect-only |
| W5 | 8 | Azure prod | Extension + Policy | Detect-only |
| W6 | 9 | Windows Server Tier-2 | SCCM | Detect-only |
| W7 | 9 | macOS (Jamf) | Jamf patch policy | Detect-only |
| W8 | 10 | Linux fleet | Ansible Tower | Detect-only |
| W9 | 10 | VDI pools | Image refresh | Detect-only |
| W10 | 11 | Mobile | Intune compliance | Mobile policy |

**Per-wave rollback:** Maintain SCCM/Intune uninstall package + maintenance token procedure. Rollback trigger: >2% host failure rate or business-critical app outage.

### Domain Controller Consideration

- Default: **defer DC sensor install** until Week 10+ with CrowdStrike guidance
- If required: dedicated `Server-DC-Minimal` prevention policy, change window, AD recovery tested

### VDI Strategy

| Pool Type | Approach |
|-----------|----------|
| **Non-persistent** | Bake sensor into gold image; fresh install each boot optional if image includes sensor |
| **Persistent** | Install once; tag `VDI/Persistent`; lighter prevention (Office macro rules tuned) |
| **AVD** | Intune on session hosts + FSLogix compatibility testing |

---

## Phase 3: Scale (Days 64–91)

### Bulk Deployment Orchestration

**SCCM (on-prem Windows majority):**

```
Collections (nested):
  CS-Pilot          → 500 machines
  CS-Ring1-IT       → 2,000
  CS-Ring2-10Pct    → 8,000
  CS-Ring3-AMER-WS  → 25,000
  CS-Ring3-EMEA-WS  → 20,000
  CS-Servers-Tier1  → 5,000 (excludes DCs)
```

- Deploy **required** with **retry** every 7 days
- Status message queries: `CSInstallStatus.ps1` reports to Splunk/Dashboard
- Failed installs → auto-ticket via ServiceNow webhook

**Intune (cloud-first / remote workers):**

- Dynamic device groups by ` enrollmentProfileName`, `deviceOwnership`
- Win32 app supersedence for sensor version upgrades
- Proactive remediations: script checks `CSFalconService` state, reinstalls if missing

**Active Directory integration (tags via OU):**

Map OU structure to `GROUPING_TAGS` at install time using SCCM/Intune variables:

```
OU=Finance,OU=Workstations,DC=corp,DC=com  →  Dept/Finance,Env/Prod
OU=Dev,OU=Servers,DC=corp,DC=com           →  Env/Dev,Platform/WinServer
```

**Azure Policy (enforce on all new VMs):**

```json
{
  "if": {
    "allOf": [
      { "field": "type", "equals": "Microsoft.Compute/virtualMachines" },
      { "field": "tags['CrowdStrike']", "notEquals": "Installed" }
    ]
  },
  "then": {
    "effect": "deployIfNotExists",
    "details": { "type": "CrowdStrike.FalconSensorForWindows" }
  }
}
```

**AWS Organizations:**

- SCP cannot install sensor — use StackSets for SSM associations across member accounts
- Tag policy: require `Environment`, `Owner` for host group mapping in Falcon

### Coverage KPIs (Phase 3 targets)

| Metric | Target |
|--------|--------|
| Sensor deployment rate | ≥95% of inventoried endpoints |
| Last seen <24h | ≥98% |
| Reduced functionality | <1% |
| Mean time to install (new asset) | <4 hours (cloud), <24 hours (on-prem) |

---

## Phase 4: Harden (Days 92–112)

### Enable Prevention (Staged)

| Host Group | Prevention Level | Week |
|------------|------------------|------|
| IT workstations | Aggressive | 14 |
| General workstations | Moderate → Aggressive | 15–16 |
| Windows Server Tier-1 | Moderate | 16 |
| Windows Server Tier-0 | Cautious (custom) | 17 |
| Linux prod | Moderate | 16 |
| macOS | Moderate | 15 |
| VDI | Custom (macro/script tuned) | 17 |

### Legacy Decommission

1. Confirm Falcon prevention active on 100% of wave
2. Remove legacy AV via SCCM/Intune uninstall package
3. Remove legacy AV exclusions from Falcon
4. Disable legacy EDR cloud console (retain export 90 days)
5. Update SOC playbooks — single pane in Falcon

### Custom IOAs & Threat Hunting

- Deploy org-specific IOAs (see `03-Custom-IOA-Playbook.md`)
- Activate Falcon LogScale / SIEM forwarding if licensed
- First purple team exercise against new stack

---

## Phase 5: Steady State (Day 113+)

### Operating Model

| Cadence | Activity |
|---------|----------|
| Daily | SOC triage, failed install queue, reduced-functionality report |
| Weekly | Sensor version compliance, new exclusion review |
| Monthly | Prevention policy review, IOA tuning, coverage vs. CMDB reconciliation |
| Quarterly | Tabletop IR, rollback drill, TAM QBR |
| Per release | Sensor update ring promotion (Ring0 → Ring3 over 21 days) |

### CMDB Reconciliation

Automated daily job:

```
CMDB asset count  vs.  Falcon host count (by tag/platform)
Delta > 2%  →  ticket to endpoint ops
Unmanaged hosts  →  auto-enroll via cloud policy or SCCM "non-compliant" collection
```

### DR Considerations

- Document CID, provisioning tokens (vault backup)
- SSO IdP failover tested
- API client secrets rotated on schedule
- Break-glass local Falcon admin accounts (2, MFA, monitored)

---

## Risk Register & Mitigations

| Risk | Impact | Mitigation |
|------|--------|------------|
| App incompatibility with prevention | Business outage | Detect-first; app compat lab; hash exclusions via CAB |
| Network block in new region | Blind spots | Pre-flight connectivity script in CI for new VNets |
| SCCM overload during big-bang | Install failures | Throttle deployments (≤5k/day per DP) |
| macOS FDA not granted | Reduced visibility | Jamf PPPC profile mandatory before sensor |
| Cloud auto-scale race condition | Unprotected instances | User-data/Extension as code — sensor in launch template |
| Token leakage | Unauthorized enrollment | Per-channel tokens; rotate on schedule; audit enrollments |
| SOC alert fatigue | Missed incidents | Tune before prevention; severity routing to SIEM |

---

## Communication Plan

| Audience | Channel | Frequency |
|----------|---------|-----------|
| Executive sponsors | Steering committee deck | Bi-weekly |
| IT ops | Teams/Slack + runbook wiki | Per wave |
| End users | Email (minimal — silent install) | Wave -1 day |
| SOC | Playbook updates, detection review | Weekly during Phase 2–4 |
| App owners | Compat testing sign-off | Phase 1–2 |

---

## Appendix: Install Command Reference

### Windows (SCCM / Intune / GPO)

```cmd
WindowsSensor.exe /install /quiet CID=<CID> ProvToken=<TOKEN> GROUPING_TAGS="Env/Prod,Cloud/OnPrem,Region/US-East"
```

### macOS (Jamf postinstall script)

```bash
/usr/sbin/installer -pkg /tmp/FalconSensorMacOS.pkg -target /
/Applications/Falcon.app/Contents/Resources/falconctl license <CID>
/Applications/Falcon.app/Contents/Resources/falconctl provisioning-token <TOKEN>
/Applications/Falcon.app/Contents/Resources/falconctl grouping-tags set "Env/Prod,Cloud/OnPrem"
```

### Linux (Ansible task)

```yaml
- name: Install Falcon sensor
  yum:
    name: "/tmp/falcon-sensor-{{ falcon_version }}.rpm"
    state: present
  notify: configure falcon

- name: Configure CID and token
  command: "/opt/CrowdStrike/falconctl -s --cid={{ falcon_cid }} --provisioning-token={{ falcon_token }}"
```

### Mobile (Intune — high level)

1. Deploy Falcon for Mobile app via Intune
2. Configure compliance policy: require Falcon enrolled
3. Conditional Access: block non-compliant devices
4. Map Azure AD groups to Falcon mobile policies

---

*Align timelines to your change freeze calendar, regional holidays, and M&A integration windows. Adjust wave sizes based on DP capacity and SOC absorption rate.*
