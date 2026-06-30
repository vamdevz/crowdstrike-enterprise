# CrowdStrike Falcon — Technical Guide

A practical reference covering core Falcon concepts and hands-on steps aligned with the CrowdStrike course modules.

---

## Table of Contents

1. [What is CrowdStrike / EDR](#module-1-what-is-crowdstrike--edr)
2. [Users and Roles](#module-2-users-and-roles)
3. [Installation](#module-3-installation)
4. [Troubleshooting](#module-4-troubleshooting)
5. [Uninstalling & Sensor Updates](#module-5-uninstalling--sensor-updates)
6. [Host Management](#module-6-host-management)
7. [Prevention Policies](#module-7-prevention-policies)
8. [Custom IOAs](#module-8-custom-ioas)
9. [Exclusions and Quarantines](#module-9-exclusions-and-quarantines)

---

## Module 1: What is CrowdStrike / EDR

### Concepts

**CrowdStrike Falcon** is a cloud-native **Endpoint Detection and Response (EDR)** platform. It protects endpoints (workstations, servers, cloud VMs, containers) by deploying a lightweight **Falcon sensor** (agent) that collects telemetry and enforces security policies.

| Term | Definition |
|------|------------|
| **EDR** | Continuous monitoring, detection, investigation, and response on endpoints |
| **Falcon sensor** | Lightweight agent installed on hosts; collects events and enforces prevention |
| **Falcon platform** | Cloud console + API where detections, policies, and host data are managed |
| **IOC** | Indicator of Compromise — known-bad artifact (hash, domain, IP) |
| **IOA** | Indicator of Attack — behavioral pattern indicating malicious activity |
| **Detection** | Alert generated when suspicious activity matches CrowdStrike or custom logic |
| **Incident** | Grouped detections representing a broader security event |
| **Threat Graph** | Falcon's correlation engine linking related activity across hosts |

#### How Falcon Works (High Level)

```
Endpoint (Sensor)  →  Cloud (Falcon Platform)  →  Analyst / SOAR
     │                        │
     │  Telemetry (events)    │  ML + IOA matching
     │  Policy enforcement    │  Detections & incidents
     └────────────────────────┘
```

**Key capabilities:**

- **Prevention** — Block malware, exploits, and suspicious behavior before damage occurs
- **Detection** — Identify threats that bypass prevention using behavioral analytics
- **Investigation** — Process tree, file writes, network connections, timeline view
- **Response** — Contain host, kill process, quarantine file, run Real Time Response (RTR) commands
- **Threat intelligence** — CrowdStrike Threat Graph and global sensor visibility

#### Falcon Sensor Modes

| Mode | Description |
|------|-------------|
| **Reduced functionality** | Sensor installed but not fully communicating (e.g., missing CID, network blocked) |
| **Normal** | Fully operational — reporting and enforcing policies |
| **Maintenance** | Used during upgrades or troubleshooting |

#### Core Console Areas

| Area | Purpose |
|------|---------|
| **Activity** | Detections, incidents, hosts, applications |
| **Investigate** | Event search, threat hunting |
| **Configure** | Policies, sensor updates, exclusions, IOAs |
| **Support** | Downloads, documentation, sensor health |

### Hands-On Steps

1. **Access the Falcon console**
   - Navigate to your tenant URL (e.g., `https://falcon.crowdstrike.com` or your region-specific URL).
   - Sign in with your assigned credentials.

2. **Verify tenant and CID**
   - Go to **Support and resources → Sensor downloads**.
   - Note your **Customer ID (CID)** — required for sensor installation.

3. **Explore a host**
   - **Host management → Hosts** → select any host.
   - Review: sensor version, last seen, OS, policies applied, recent detections.

4. **Review a detection (if available)**
   - **Investigate → Detections** → open a detection.
   - Examine: process tree, command line, parent process, file hash, user context.

5. **Understand the data flow**
   - On a test endpoint, run a benign process and confirm it appears in **Investigate → Event search** (may take a few minutes).

---

## Module 2: Users and Roles

### Concepts

Falcon uses **Role-Based Access Control (RBAC)**. Users are assigned one or more **roles** that define what they can view and change in the console and API.

#### Common Built-In Roles

| Role | Typical Use |
|------|-------------|
| **Falcon Administrator** | Full platform configuration and user management |
| **Falcon Analyst** | View and manage detections, incidents, hosts |
| **Falcon Investigator** | Deep investigation, limited config changes |
| **Falcon Real Time Responder** | Execute RTR sessions on hosts |
| **Falcon Host Admin** | Host grouping, tags, sensor policies |
| **Falcon Prevention Policy Administrator** | Create and assign prevention policies |
| **Falcon API Client** | API-only access (used for integrations) |

#### Permission Concepts

- **Read vs. Write** — Some roles are view-only; others can modify policies or respond to threats.
- **Scope** — Roles may be limited to specific host groups or policy areas.
- **API clients** — Separate from human users; used for SIEM, SOAR, and automation.
- **SSO / IdP** — Enterprise deployments often integrate Azure AD, Okta, or similar for federated login.

#### Best Practices

- Follow **least privilege** — assign the minimum role needed.
- Use **break-glass admin** accounts sparingly and monitor their use.
- Separate **analyst** and **administrator** duties in production tenants.
- Rotate API client secrets on a defined schedule.

### Hands-On Steps

1. **View your role**
   - Click your profile (top-right) → **User settings** or **My account**.
   - Note assigned roles and permissions.

2. **List users (requires admin role)**
   - **Support and resources → User management → Users**.
   - Review active users, last login, and assigned roles.

3. **Create a test user (lab only)**
   - **User management → Users → Add user**.
   - Assign email, name, and role (e.g., **Falcon Analyst**).
   - User receives invitation email to activate account.

4. **Create an API client (lab only)**
   - **Support and resources → API clients and keys → Add new API client**.
   - Select scopes (e.g., `Detections: Read`, `Hosts: Read`).
   - Save the **Client ID** and **Client Secret** securely (secret shown once).

5. **Test API access (optional)**
   ```bash
   # Obtain OAuth2 token (replace placeholders)
   curl -X POST "https://api.crowdstrike.com/oauth2/token" \
     -H "Content-Type: application/x-www-form-urlencoded" \
     -d "client_id=YOUR_CLIENT_ID&client_secret=YOUR_CLIENT_SECRET"

   # Query hosts (use token from above)
   curl -X GET "https://api.crowdstrike.com/devices/queries/devices/v1" \
     -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
   ```

---

## Module 3: Installation

### Concepts

The **Falcon sensor** must be installed on every endpoint you want to protect. Installation ties the host to your tenant via the **CID** and an optional **Provisioning Token** (recommended for mass deployment).

#### Installation Methods

| Method | Best For |
|--------|----------|
| **Manual installer** | Single machines, testing, macOS/Linux |
| **GPO (Windows)** | Domain-joined Windows endpoints |
| **SCCM / Intune / Jamf** | Enterprise MDM deployment |
| **Scripted (CLI)** | Automation, CI/CD, cloud VM bootstrap |
| **Cloud VM extensions** | AWS, Azure, GCP marketplace images |

#### Prerequisites

- Valid **CID** (32-character hex string)
- **Provisioning token** (if required by tenant policy)
- Outbound HTTPS to CrowdStrike cloud (typically port **443**)
- Admin/root privileges on the endpoint
- Compatible OS and architecture (x64 Windows, Linux distros, macOS)

#### Key Windows Install Switches

| Switch | Purpose |
|--------|---------|
| `/install` | Install silently |
| `/quiet` | Suppress UI |
| `CID=<your-cid>` | Bind sensor to tenant |
| `ProvToken=<token>` | Use provisioning token |
| `GROUPING_TAGS=<tag>` | Apply tags at install time |

#### Post-Install Verification

- Sensor service running (`CSFalconService` on Windows)
- Host appears in **Host management → Hosts** within ~5–15 minutes
- Sensor version and policy assignment visible on host detail page

### Hands-On Steps

#### Windows — Manual Install

1. Download installer from **Support and resources → Sensor downloads**.
2. Open elevated Command Prompt or PowerShell:
   ```powershell
   .\WindowsSensor.exe /install /quiet CID=YOUR_CID_HERE ProvToken=YOUR_PROV_TOKEN
   ```
3. Verify service:
   ```powershell
   Get-Service CSFalconService
   ```
4. Confirm in console: **Host management → Hosts** → search by hostname.

#### Windows — GPO Deployment (Overview)

1. Copy `WindowsSensor.exe` to a network share accessible by target machines.
2. Create a GPO: **Computer Configuration → Policies → Software Settings → Software installation**.
3. Assign the package or use a startup script with silent install switches.
4. Link GPO to target OU; force policy update: `gpupdate /force`.

#### Linux — Manual Install

```bash
# Example for RHEL/CentOS (.rpm)
sudo yum install ./falcon-sensor-*.rpm
sudo /opt/CrowdStrike/falconctl -s --cid=YOUR_CID
sudo /opt/CrowdStrike/falconctl -s --provisioning-token=YOUR_PROV_TOKEN
sudo systemctl start falcon-sensor
sudo systemctl enable falcon-sensor
```

#### macOS — Manual Install

```bash
sudo installer -pkg FalconSensorMacOS.pkg -target /
sudo /Applications/Falcon.app/Contents/Resources/falconctl license YOUR_CID
sudo /Applications/Falcon.app/Contents/Resources/falconctl provisioning-token YOUR_PROV_TOKEN
sudo launchctl load /Library/LaunchDaemons/com.crowdstrike.falcon.plist
```

#### Validate Connectivity

- Host status: **Normal** (not "Reduced functionality")
- Last seen timestamp updates regularly
- No persistent "Sensor not communicating" alerts

---

## Module 4: Troubleshooting

### Concepts

Most sensor issues fall into a few categories: **connectivity**, **installation/configuration**, **conflicting software**, or **policy/exclusion** problems.

#### Common Symptoms

| Symptom | Likely Cause |
|---------|--------------|
| Host not appearing in console | Wrong CID, blocked outbound traffic, install failed |
| Reduced functionality mode | Firewall/proxy blocking cloud, expired cert issues |
| High CPU from sensor | Aggressive scanning, conflict with AV, outdated sensor |
| Prevention not blocking | Policy not assigned, exclusion in place, detection-only mode |
| RTR fails | Missing RTR role, host offline, sensor version mismatch |

#### Key Log Locations

| OS | Path |
|----|------|
| **Windows** | `C:\Windows\System32\drivers\CrowdStrike\` (driver logs), Event Viewer → Applications and Services Logs → CrowdStrike Falcon |
| **Linux** | `/opt/CrowdStrike/falconctl`, `journalctl -u falcon-sensor` |
| **macOS** | `/Library/Logs/CrowdStrike/`, Console.app |

#### Diagnostic Commands

**Windows (PowerShell — admin):**
```powershell
# Sensor version and CID
& "C:\Program Files\CrowdStrike\CSFalconService.exe" -g

# Connectivity test (if available in your sensor version)
# Check Windows Event Log for CrowdStrike entries
Get-WinEvent -LogName "CrowdStrike-Falcon" -MaxEvents 20
```

**Linux:**
```bash
sudo /opt/CrowdStrike/falconctl -g --version
sudo /opt/CrowdStrike/falconctl -g --cid
sudo /opt/CrowdStrike/falconctl -g --aid
sudo journalctl -u falcon-sensor --since "1 hour ago"
```

#### Network Requirements

Ensure outbound HTTPS (443) to CrowdStrike cloud endpoints. If using a proxy:

```bash
# Linux example
sudo /opt/CrowdStrike/falconctl -s --aph=proxy.example.com --app=8080
```

Document all proxy and firewall exceptions per CrowdStrike's current host list for your region.

### Hands-On Steps

1. **Identify the problem host**
   - **Host management → Hosts** → filter by status (e.g., "Reduced functionality").

2. **Review host details**
   - Sensor version, OS, last seen, applied policies, tags, and recent alerts.

3. **Check sensor service locally**
   - Windows: `Get-Service CSFalconService`
   - Linux: `systemctl status falcon-sensor`

4. **Verify CID and AID**
   - CID must match your tenant.
   - **AID** (Agent ID) uniquely identifies the host in Falcon.

5. **Test network connectivity**
   - From the host, verify HTTPS access to your Falcon cloud region.
   - Check corporate firewall/proxy logs for blocked CrowdStrike domains.

6. **Review conflicting software**
   - Other full-disk AV, DLP, or endpoint encryption tools can conflict.
   - Consult CrowdStrike compatibility documentation for co-existence guidance.

7. **Escalate with support data**
   - Collect sensor logs and host AID.
   - **Support and resources → Support portal** → open a case with timestamps and symptoms.

8. **Use Real Time Response for remote diagnosis (if permitted)**
   - **Host management → Hosts** → select host → **Real Time Response → Start session**.
   - Run read-only commands to inspect processes, services, and connectivity.

---

## Module 5: Uninstalling & Sensor Updates

### Concepts

#### Sensor Updates

- Falcon sensors receive updates via **Sensor update policies** (not traditional manual patching in most deployments).
- Policies define: **release channel** (e.g., Production, Preview), **target version**, and **schedule**.
- Staged rollouts reduce risk — pilot group first, then production.

| Channel | Use Case |
|---------|----------|
| **Production (Latest)** | Stable release for most hosts |
| **Preview** | Early access for test/lab groups |
| **Pinned version** | Hold specific version for compliance or app compatibility |

#### Uninstalling the Sensor

- Uninstall typically requires a **Maintenance Token** (also called uninstall token) to prevent unauthorized removal by malware or users.
- Without the token, uninstall is blocked by design.

#### Maintenance Token

- Generated in console: **Host management → Maintenance token** (or during host actions).
- Required for: uninstall, sensor downgrade, some configuration changes.
- Time-limited — use promptly after generation.

### Hands-On Steps

#### Configure Sensor Update Policy

1. **Configuration management → Sensor update management → Sensor update policies**.
2. **Create policy** → name it (e.g., `Production-Windows-Latest`).
3. Set platform (Windows/Linux/macOS), release channel, and optional schedule.
4. Assign to host group via **Policy assignments** or host group settings.
5. Monitor rollout: **Host management → Hosts** → filter by sensor version.

#### Manually Trigger Update (if supported)

- On host detail page, check if **Update sensor** action is available (depends on role and policy).

#### Generate Maintenance Token

1. **Host management → Hosts** → select target host(s).
2. **Actions → Generate maintenance token** (or equivalent in your console version).
3. Copy token — valid for limited time.

#### Windows Uninstall

```powershell
# With maintenance token
.\WindowsSensor.exe /uninstall /quiet MAINTENANCE_TOKEN=YOUR_TOKEN
```

Or via host action in console: **Actions → Uninstall** (uses token workflow).

#### Linux Uninstall

```bash
sudo /opt/CrowdStrike/falconctl -d -f --maintenance-token=YOUR_TOKEN
sudo yum remove falcon-sensor   # or apt remove
```

#### macOS Uninstall

```bash
sudo /Applications/Falcon.app/Contents/Resources/falconctl uninstall --maintenance-token YOUR_TOKEN
```

#### Verify Removal

- Sensor service/process no longer running.
- Host shows as **Uninstalled** or disappears from active hosts after grace period.
- Reinstall requires fresh install with CID and provisioning token.

---

## Module 6: Host Management

### Concepts

**Host management** organizes endpoints for policy assignment, reporting, and operational scale.

#### Key Objects

| Object | Purpose |
|--------|---------|
| **Host** | Single endpoint with AID, hostname, OS, sensor version |
| **Host group** | Dynamic or static collection of hosts |
| **Grouping tags** | Key-value labels (e.g., `Site/EMEA`, `Env/Production`) |
| **Policy assignment** | Link prevention, sensor update, and other policies to groups |

#### Host Group Types

| Type | Behavior |
|------|----------|
| **Static** | Manually added hosts |
| **Dynamic (rule-based)** | Auto-populated by OS, domain, tag, or other criteria |
| **Hybrid** | Combination of rules and manual additions |

#### Tags

- Applied at install (`GROUPING_TAGS`) or via console/API.
- Format: `Key/Value` (e.g., `Department/Finance`).
- Used for: policy scoping, detection filtering, reporting.

#### Best Practices

- Design groups around **policy boundaries** (e.g., servers vs. workstations, prod vs. dev).
- Use tags for flexible metadata; use groups for policy assignment.
- Avoid overlapping policies that conflict on the same host.
- Document group membership rules for change management.

### Hands-On Steps

1. **View all hosts**
   - **Host management → Hosts**.
   - Use filters: OS, sensor version, last seen, tags, status.

2. **Create a dynamic host group**
   - **Host management → Host groups → Create host group**.
   - Name: `Windows-Servers-Prod`.
   - Rule example: `Platform name = Windows` AND `Grouping tags contains Env/Production`.
   - Save and verify member count.

3. **Apply tags to a host**
   - Select host → **Actions → Manage tags** → add `Env/Lab`.
   - Confirm tag appears on host detail page.

4. **Bulk tag via install**
   ```powershell
   .\WindowsSensor.exe /install /quiet CID=YOUR_CID GROUPING_TAGS="Site/London,Env/Lab"
   ```

5. **Assign policies to a host group**
   - **Configuration management → Prevention policies** (or Sensor update policies).
   - Open policy → **Policy assignments** → assign to `Windows-Servers-Prod`.

6. **Verify effective policy on host**
   - Host detail → **Policies** tab → confirm prevention and update policies applied.

7. **Use API to query hosts by group (optional)**
   ```bash
   curl -X GET "https://api.crowdstrike.com/devices/queries/host-group-members/v1?ids=GROUP_ID" \
     -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
   ```

---

## Module 7: Prevention Policies

### Concepts

**Prevention policies** define what the sensor blocks **before** execution completes. They are the first line of defense.

#### Prevention Settings (Typical Categories)

| Category | What It Controls |
|----------|------------------|
| **Cloud Anti-malware** | ML and cloud lookup for known malware |
| **Sensor Anti-malware** | On-sensor ML detection |
| **Exploit prevention** | Block exploit techniques (heap spray, ROP, etc.) |
| **Behavioral prevention** | Suspicious process chains, credential theft, etc. |
| **Machine learning** | Sensitivity levels for ML detections |
| **Adware & PUP** | Potentially unwanted programs |
| **Script-based attacks** | PowerShell, WMI, Office macro abuse |

#### Policy Hierarchy

- One prevention policy per platform per host (last assigned wins if multiple — avoid overlaps).
- Assign via **host groups** for scale.
- **Prevention vs. detection**: Prevention blocks; detection-only generates alerts without blocking.

#### Sensitivity Levels

| Level | Trade-off |
|-------|-----------|
| **Disabled** | No blocking in that category |
| **Cautious / Moderate / Aggressive** | Increasing block rate vs. false positive risk |

#### Best Practices

- Start with CrowdStrike **recommended templates** for your environment type.
- Pilot aggressive settings on a lab group before production rollout.
- Pair prevention with **exclusions** only when necessary (see Module 9).
- Review blocked events in **Investigate → Event search** and **Prevention policy** reports.

### Hands-On Steps

1. **Review default policies**
   - **Configuration management → Prevention policies**.
   - Note platform-specific defaults (Windows, Mac, Linux).

2. **Create a custom prevention policy**
   - **Create policy** → Platform: Windows.
   - Name: `Windows-Workstations-Aggressive`.
   - Configure categories:
     - Cloud Anti-malware: **Aggressive**
     - Exploit prevention: **Enable**
     - Behavioral prevention: **Enable** (credential theft, ransomware patterns)
     - Script-based execution monitoring: **Enable**

3. **Assign to host group**
   - Policy → **Policy assignments** → select `Windows-Workstations-Prod`.

4. **Validate on a test host**
   - Use CrowdStrike's **Detection and Prevention Policy Validation** (if available in your tenant) or a known-safe test artifact in an isolated lab.
   - **Do not run live malware in production.**

5. **Review prevention events**
   - **Investigate → Event search**.
   - Filter: `event_simpleName=Blocked*` or prevention-related event types.
   - Confirm policy name appears on events.

6. **Tune false positives**
   - If legitimate app blocked, document hash/path and plan exclusion (Module 9).
   - Consider lowering sensitivity for specific category before broad exclusions.

7. **Document policy intent**
   - Maintain a change log: policy name, settings, assigned groups, date, approver.

---

## Module 8: Custom IOAs

### Concepts

**IOA (Indicator of Attack)** rules detect malicious **behavior**, not just known bad files. CrowdStrike provides built-in IOAs; **Custom IOAs** let you define organization-specific detection logic.

#### IOA vs. IOC

| Type | Detects | Example |
|------|---------|---------|
| **IOC** | Known bad artifact | Malware hash, C2 domain |
| **IOA** | Attack behavior | `powershell.exe -enc` spawned by `winword.exe` |

#### Custom IOA Rule Structure

| Component | Description |
|-----------|-------------|
| **Platform** | Windows, Mac, Linux |
| **Rule group** | Container for related rules |
| **Rule name / description** | Human-readable identifier |
| **Pattern** | Boolean logic over event fields |
| **Severity** | Informational → Critical |
| **Action** | Detect only, or detect + prevent (if supported) |
| **Grandparent / Parent / Child process** | Process chain conditions |

#### Common Use Cases

- Detect unauthorized admin tools in production
- Alert on execution from user-writable directories
- Flag specific LOLBin abuse patterns unique to your environment
- Compliance monitoring (e.g., unapproved remote access tools)

#### Best Practices

- Test rules in **detect-only** mode before enabling prevention.
- Use narrow conditions to reduce false positives.
- Version and peer-review custom rules like code.
- Monitor rule match volume after deployment.

### Hands-On Steps

1. **Navigate to Custom IOAs**
   - **Configuration management → Custom IOA → IOA management** (or **Custom IOA rules** depending on console version).

2. **Create a rule group**
   - **Create rule group** → Platform: Windows.
   - Name: `Org-Suspicious-Execution`.

3. **Create a custom IOA rule (example: encoded PowerShell from Office)**
   - **Add rule** within the group.
   - **Rule name:** `Suspicious Encoded PowerShell from Office`
   - **Severity:** High
   - **Pattern logic (conceptual):**
     - Parent process name contains `winword.exe` OR `excel.exe` OR `outlook.exe`
     - Child process name is `powershell.exe`
     - Command line contains `-enc` OR `-EncodedCommand`
   - **Action:** Detect (start with detect-only)

4. **Enable the rule group**
   - Toggle group to **Enabled**.
   - Assign to hosts via policy linkage (follow console prompts for your version).

5. **Test in lab**
   - On an isolated test machine with Falcon sensor:
     - Simulate benign pattern if possible (e.g., run a controlled script matching conditions in a VM).
   - Confirm detection appears in **Investigate → Detections** with custom IOA attribution.

6. **Review and tune**
   - After 1–2 weeks, review match count and false positive rate.
   - Refine pattern (add exclusions, tighten process conditions).

7. **API management (optional)**
   - Custom IOAs can be managed via Falcon API for GitOps-style workflows (`/ioa/excluded-entities`, custom IOA endpoints per API docs).

---

## Module 9: Exclusions and Quarantines

### Concepts

#### Exclusions

**Exclusions** prevent Falcon from blocking or detecting specific files, paths, processes, or behaviors. Use sparingly — each exclusion reduces visibility and protection.

| Exclusion Type | Example |
|----------------|---------|
| **MD5 hash** | Known-good internal tool with false positive |
| **File path** | `C:\Program Files\Vendor\App\agent.exe` |
| **Process name** | Legacy app spawning benign child processes |
| **Command line** | Specific scheduled task argument |
| **Registry key / Module** | Signed driver or security product component |

Exclusions can be scoped via **exclusion policies** assigned to host groups.

#### Quarantine

When Falcon blocks or detects malicious files, it may **quarantine** them (move to encrypted store, prevent execution).

| Action | Description |
|--------|-------------|
| **Quarantine** | Isolate file on host |
| **Restore** | Return file to original location (requires analyst action) |
| **Delete** | Permanently remove quarantined file |

Quarantine actions appear in detection details and host timeline.

#### Exclusion vs. Allow List vs. Suppression

| Mechanism | Purpose |
|-----------|---------|
| **Exclusion** | Never scan/block matching artifact |
| **IOA exclusion** | Suppress specific IOA rule matches for an entity |
| **Detection suppression** | Hide or reduce noise from known benign detections |

#### Best Practices

- Require **approval workflow** for production exclusions (ticket + security review).
- Prefer **hash-based** exclusions over broad path exclusions.
- Set **expiration dates** on temporary exclusions.
- Audit exclusions quarterly — remove stale entries.
- Never exclude entire directories like `C:\` or user profile roots.

### Hands-On Steps

#### Create an Exclusion Policy

1. **Configuration management → Exclusions → Exclusion policies**.
2. **Create policy** → Name: `Finance-App-Exclusions`.
3. **Add exclusion:**
   - Type: **Process name** or **Hash (MD5/SHA256)**.
   - Value: e.g., SHA256 of approved internal binary.
   - Description: `Finance batch processor — ticket INC-1234`.
4. Assign policy to host group: `Finance-Workstations`.
5. Verify on host: blocked event should stop after sensor policy refresh (may take up to ~15 minutes).

#### Create a Path Exclusion (narrow scope)

```
Type: File path (Windows)
Value: C:\Program Files\Contoso\Payroll\payroll.exe
Comment: Approved payroll app — FP on behavioral rule 2024-06
Expiration: Set review date
```

#### Manage Quarantined Files

1. **Investigate → Detections** → open detection with quarantined file.
2. Review file hash, path, and verdict.
3. **If malicious:** leave quarantined or delete; close incident.
4. **If false positive:**
   - **Restore** file (if business need requires).
   - Create hash-based exclusion.
   - Document in ticket.

#### Bulk Quarantine Review

- **Activity → Quarantined files** (or filter in Event search).
- Sort by date, host, or detection type.
- Prioritize by severity and asset criticality.

#### IOA Rule Exclusion (targeted)

1. Open a detection triggered by custom or built-in IOA.
2. **Actions → Create exclusion** for specific IOA + entity combination.
3. Prefer this over global exclusions when only one rule causes FP.

#### Audit Exclusions

1. **Configuration management → Exclusions**.
2. Export or review all policies.
3. Remove unused exclusions; validate remaining entries against change records.

---

## Appendix A: Quick Reference

### Essential Console Paths

| Task | Path |
|------|------|
| Download sensor | Support and resources → Sensor downloads |
| View hosts | Host management → Hosts |
| Prevention policies | Configuration management → Prevention policies |
| Sensor updates | Configuration management → Sensor update management |
| Custom IOAs | Configuration management → Custom IOA |
| Exclusions | Configuration management → Exclusions |
| Detections | Investigate → Detections |
| Event search | Investigate → Event search |
| User management | Support and resources → User management |

### Sensor Health Checklist

- [ ] CSFalconService (or equivalent) running
- [ ] Correct CID configured
- [ ] Host shows **Normal** status in console
- [ ] Last seen within expected interval
- [ ] Prevention policy assigned
- [ ] Sensor version matches update policy
- [ ] No unresolved reduced-functionality alerts

### Deployment Checklist

- [ ] CID and provisioning tokens documented
- [ ] Network/firewall rules approved
- [ ] Host groups and tags designed
- [ ] Prevention policies created and assigned
- [ ] Sensor update policy configured (staged rollout)
- [ ] RBAC users and roles provisioned
- [ ] Exclusion process defined
- [ ] SOC runbooks for detections and quarantine

---

## Appendix B: Glossary

| Term | Definition |
|------|------------|
| **AID** | Agent ID — unique host identifier in Falcon |
| **CID** | Customer ID — tenant identifier for sensor registration |
| **EDR** | Endpoint Detection and Response |
| **IOA** | Indicator of Attack — behavioral detection |
| **IOC** | Indicator of Compromise — artifact-based indicator |
| **RTR** | Real Time Response — remote shell on endpoint |
| **Sensor** | Falcon agent installed on endpoint |
| **Provisioning token** | Token for authorized mass sensor deployment |
| **Maintenance token** | Token required for uninstall or maintenance operations |

---

*This guide is intended for training and lab use. Always follow your organization's change management, security policies, and CrowdStrike official documentation for production deployments.*
