# Automation Use Cases — Falcon API & Orchestration

Enterprise automation patterns for SOAR engineers, platform teams, and detection engineers. Assumes OAuth2 API clients with least-privilege scopes stored in enterprise secrets management (Azure Key Vault, HashiCorp Vault, AWS Secrets Manager).

---

## API Foundation

### Authentication

```python
import requests

def get_token(client_id: str, client_secret: str, base_url: str = "https://api.crowdstrike.com") -> str:
    r = requests.post(
        f"{base_url}/oauth2/token",
        data={"client_id": client_id, "client_secret": client_secret},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    r.raise_for_status()
    return r.json()["access_token"]
```

**Regional base URLs:** `api.us-2.crowdstrike.com`, `api.eu-1.crowdstrike.com`, `api.laggar.gcw.crowdstrike.com` — match your tenant.

### Recommended API Client Separation

| Client Name | Scopes | Used By |
|-------------|--------|---------|
| `soc-readonly` | Detections Read, Hosts Read | Dashboards, CMDB sync |
| `soar-responder` | Detections Read/Write, Hosts Read/Write, RTR Admin | SOAR playbooks |
| `deploy-automation` | Host Groups Read/Write, Sensor Download | CI/CD, SCCM callback |
| `detection-eng` | Custom IOA Read/Write, Exclusions Read/Write | GitOps pipeline |
| `reporting` | Incidents Read, Event Search Read | Scheduled reports |

Rotate secrets every 90 days; dual API clients for zero-downtime rotation.

---

## Use Case 1: Detection Webhook → SOAR Case Creation

**Trigger:** Falcon Detection Summary event (Streaming API or webhook via intermediary).

**Flow:**

```
Falcon Streaming API → Kafka/Event Hub → SOAR (XSOAR/Siemplify/Tines)
  → Enrich: CMDB, IdP, geo
  → Dedupe: same CompositeId within 24h
  → Create ServiceNow/Jira case
  → Route by severity + host tier
```

**Streaming API consumer (Python sketch):**

```python
from falconpy import EventStreams

def consume_detections():
    falcon = EventStreams(creds={"client_id": CID, "client_secret": SECRET})
    resp = falcon.list_available_streams(app_id="soar_consumer")
    # Open stream, parse DetectionSummaryEvent JSON
    for event in stream:
        if event.get("metadata", {}).get("eventType") == "DetectionSummaryEvent":
            soar.create_incident(map_detection(event))
```

**Dedupe key:** `{CompositeId}` or `{DeviceId}:{BehaviorId}` — prevents alert storms.

---

## Use Case 2: Auto-Contain with Guardrails

**Trigger:** Critical severity + specific IOA patterns (ransomware precursor, LSASS dump on server).

```python
def auto_contain(device_id: str, detection: dict) -> bool:
    if detection["max_severity"] != "Critical":
        return False
    if not ioa_in_allowlist(detection, AUTO_CONTAIN_IOAS):
        return False
    if get_cmdb_tier(device_id) == "TIER0" and not detection.get("confidence", 0) >= 80:
        return False  # human approval required
    if change_ticket_active(device_id):
        return False

    falcon.perform_action(action_name="contain", ids=[device_id])
    audit_log("auto_contain", device_id, detection["detection_id"])
    return True
```

**Post-action:** Slack/Teams notification with undo link (lift contain) valid for 15 min if FP suspected.

---

## Use Case 3: CMDB ↔ Falcon Host Reconciliation

**Schedule:** Daily 02:00 UTC.

```python
def reconcile():
    cmdb_hosts = set(cmdb.get_all_managed_endpoints())  # hostname normalized
    falcon_hosts = set(h["hostname"].lower() for h in falcon.query_devices(filter="last_seen:>'-7d'"))
    
    missing_sensor = cmdb_hosts - falcon_hosts
    ghost_falcon = falcon_hosts - cmdb_hosts  # stale CMDB or rogue
    
    for h in missing_sensor:
        ticketing.create("Falcon sensor missing", hostname=h, priority="P3")
    
    metrics.gauge("falcon.coverage_pct", len(falcon_hosts & cmdb_hosts) / len(cmdb_hosts))
```

**Enhancement:** Push `missing_sensor` list to SCCM as dynamic collection for remedial deployment.

---

## Use Case 4: Dynamic Exclusion from Change Management

**Trigger:** ServiceNow change approved with CI list + maintenance window.

```python
def sync_change_exclusions():
    changes = servicenow.get_active_changes(category="security_tool_maintenance")
    for change in changes:
        for ci in change.affected_cis:
            falcon.create_ioa_exclusion(
                rule_group="Org-Maintenance",
                hostname=ci.hostname,
                expires=change.end_time,
                ticket=change.number,
            )
    falcon.purge_expired_exclusions()  # custom cleanup job
```

Prevents FP during planned DBA or backup vendor updates without permanent exclusions.

---

## Use Case 5: GitOps for Custom IOAs

**Repo structure:**

```
falcon-ioa/
├── staging/
│   └── rules/
│       ├── IOA-001-lsass.json
│       └── IOA-012-vss.json
├── production/
│   └── rules/          # promoted via PR approval
├── schemas/
│   └── ioa-rule.schema.json
└── .github/workflows/
    └── deploy-ioa.yml
```

**CI pipeline:**

```yaml
# deploy-ioa.yml
on:
  pull_request:
    paths: ['production/rules/**']
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python scripts/validate_schema.py production/rules/
  deploy-staging:
    if: github.ref == 'refs/heads/main'
    steps:
      - run: python scripts/deploy_ioa.py --cid $STAGING_CID --path staging/rules/
  deploy-prod:
    needs: deploy-staging
    environment: production  # manual approval gate
    steps:
      - run: python scripts/deploy_ioa.py --cid $PROD_CID --path production/rules/
```

**Deploy script logic:** Diff JSON vs. API state → create/update/delete rules → Slack notify.

---

## Use Case 6: Sensor Health Remediation via SCCM/Intune Trigger

**Trigger:** Falcon API reports host `reduced_functionality` or last_seen >48h.

```python
def remediate_unhealthy_sensors():
    unhealthy = falcon.query_devices(filter="status:'reduced_functionality'+last_seen:>'-3d'")
    for device in unhealthy:
        if device.platform == "Windows":
            sccm.trigger_deployment(
                collection="CS-Remediate",
                device_name=device.hostname,
                program="CrowdStrike Repair",
            )
        elif device.platform == "Mac":
            jamf.run_policy(policy_id=JAMF_CS_REPAIR, device_id=device.serial)
```

**Repair script (Intune proactive remediation):**

```powershell
# Remediate-CSFalcon.ps1
if ((Get-Service CSFalconService -ErrorAction SilentlyContinue).Status -ne 'Running') {
    Start-Service CSFalconService
}
# Re-apply CID if missing
& "C:\Program Files\CrowdStrike\CSFalconService.exe" -g --cid
if ($LASTEXITCODE -ne 0) { & "$env:ProgramData\CS\Reinstall-Falcon.ps1" }
```

---

## Use Case 7: IOC Bulk Import from Threat Intel

**Trigger:** MISP/OpenCTI/STIX feed publishes new campaign IOCs.

```python
def push_iocs(indicators: list):
    # Falcon custom IOC (verify API module for your tier)
    for batch in chunks(indicators, 100):
        falcon.indicator_create(
            body={
                "indicators": [
                    {
                        "type": i.type,  # md5, sha256, domain
                        "value": i.value,
                        "action": "detect",
                        "severity": "high",
                        "description": f"Intel feed {i.source} {i.campaign}",
                        "expiration": i.expires.isoformat(),
                    }
                    for i in batch
                ]
            }
        )
```

**TTL:** All intel IOCs expire in 30 days unless renewed — prevents stale blocklist growth.

---

## Use Case 8: Scheduled Threat Hunt Reports

**Schedule:** Weekly; LogScale or Event Search saved queries.

```python
def run_hunt_queries():
    queries = load_yaml("hunts/weekly.yaml")
    for hunt in queries:
        results = falcon.event_search(query=hunt["fql"], time_range="7d")
        if results.count > hunt.get("threshold", 0):
            report = generate_pdf(hunt["name"], results)
            email.send(to="soc-leads@corp.com", subject=f"Hunt Hit: {hunt['name']}", attach=report)
            if hunt.get("auto_case") and results.count > hunt["auto_case"]:
                soar.create_incident(hunt["name"], results)
```

**Example hunt config:**

```yaml
- name: rare_persistence_run_key
  fql: |
    event_simpleName=RegGenericValueSet
    RegKeyPath=/\\CurrentVersion\\Run/
    | stats count by RegKeyPath, RegValueName, ComputerName
    | where count < 5
  threshold: 0
  auto_case: 3
```

---

## Use Case 9: User Offboarding — Host Isolation Check

**Trigger:** HR offboarding ticket closed in ServiceNow.

```python
def offboarding_security_sweep(user_upn: str):
    hosts = falcon.query_devices(filter=f"last_login_user:'{user_upn}'")
    detections = falcon.query_detections(filter=f"username:'{user_upn}'", days=30)
    
    idp.revoke_sessions(user_upn)
    
    if detections.count > 0:
        ir.create_case(f"Offboarding sweep — active detections for {user_upn}")
    
    for h in hosts:
        falcon.perform_action("contain", ids=[h.device_id])  # if policy requires until disk wipe
        asset_mgmt.schedule_wipe(h.device_id, ticket=offboarding_ticket)
```

Coordinate with legal hold — skip wipe if hold flag set.

---

## Use Case 10: Cloud Auto-Tagging from CSP APIs

**Trigger:** New EC2/Azure VM registered in Falcon (first seen).

```python
def tag_cloud_hosts():
    untagged = falcon.query_devices(filter="tags:!'Cloud/'")
    for device in untagged:
        cloud_meta = resolve_from_csp(device.machine_domain, device.serial_number)
        if cloud_meta:
            falcon.update_device_tags(
                device_id=device.device_id,
                tags=[
                    f"Cloud/{cloud_meta.provider}",
                    f"Env/{cloud_meta.environment}",
                    f"Region/{cloud_meta.region}",
                    f"Owner/{cloud_meta.team}",
                ],
            )
```

Ensures prevention policies apply without manual tagging lag.

---

## Use Case 11: Prevention Policy Drift Detection

**Schedule:** Daily.

```python
EXPECTED = {
    "Windows-Workstations-Prod": "policy_id_abc",
    "Windows-Servers-Tier1": "policy_id_def",
}

def detect_policy_drift():
    for group_name, expected_policy in EXPECTED.items():
        hosts = falcon.get_hosts_in_group(group_name)
        drifted = [h for h in hosts if h.prevention_policy_id != expected_policy]
        if drifted:
            alert_platform_team(group_name, len(drifted), drifted[:10])
```

Often caused by manual host moves or overlapping group membership — fix group rules, not individual hosts.

---

## Use Case 12: RTR Orchestrated Response Playbook

**SOAR playbook steps (XSOAR example):**

```yaml
id: falcon_ransomware_contain_hunt
tasks:
  - id: get_detection
    type: crowdstrike-falcon-get-detection
  - id: contain_host
    type: crowdstrike-falcon-contain
    conditions:
      - label: critical
        condition: ${inputs.severity} == Critical
  - id: rtr_kill_process
    type: crowdstrike-rtr-execute
    script: kill ${inputs.malicious_pid}
  - id: fleet_hunt
    type: crowdstrike-event-search
    query: SHA256HashData:${inputs.sha256}
  - id: block_hash
    type: pan-os-register
    # Block at firewall if C2 identified
```

All write actions require analyst approval task in production.

---

## Use Case 13: Executive & Compliance Reporting

**Schedule:** Monthly PDF to GRC.

```python
def compliance_report(month: str):
    data = {
        "total_hosts": falcon.count_devices(),
        "coverage_24h": falcon.count_devices(filter="last_seen:>'-1d'"),
        "critical_detections": falcon.count_detections(severity="Critical", month=month),
        "mttr_hours": siem.get_mttr("falcon", month=month),
        "open_p1_cases": itsm.count_open(priority=1, source="falcon"),
        "exclusion_count": falcon.count_exclusions(),
        "sensor_version_compliance": falcon.sensor_version_stats(),
        "pci_hosts_noncompliant": falcon.query_devices(
            filter="tags:'Compliance/PCI'+status!'normal'"
        ).count,
    }
    return render_template("monthly_falcon_grc.html", **data)
```

---

## Use Case 14: Terraform / IaC for Falcon Configuration

Manage host groups, prevention policies (where API supports), and sensor update policies as code.

```hcl
# Illustrative — adapt to crowdstrike provider when available
resource "crowdstrike_host_group" "win_servers_prod" {
  name     = "Windows-Servers-Prod"
  platform = "windows"
  filter   = "platform_name:'Windows'+product_type_desc:'Server'+tags:'Env/Prod'"
}

resource "crowdstrike_prevention_policy_assignment" "servers" {
  policy_id     = crowdstrike_prevention_policy.server_moderate.id
  host_group_id = crowdstrike_host_group.win_servers_prod.id
}
```

**State:** Remote backend; separate workspaces for staging vs. production CID.

---

## Error Handling & Rate Limits

| API Limit | Mitigation |
|-----------|------------|
| 429 Too Many Requests | Exponential backoff; respect `X-Ratelimit-RetryAfter` |
| 403 Scope | Fail pipeline; alert platform team |
| Token expiry (30 min) | Refresh token in long-running jobs |

```python
from tenacity import retry, wait_exponential, stop_after_attempt

@retry(wait=wait_exponential(min=2, max=60), stop=stop_after_attempt(5))
def api_call(func, *args, **kwargs):
    return func(*args, **kwargs)
```

---

## Security Controls for Automation

- [ ] API secrets in vault — never in repo
- [ ] Separate clients per automation boundary
- [ ] All contain/kill actions logged to immutable SIEM index
- [ ] SOAR approval gates for write actions in prod
- [ ] Break-glass human override documented
- [ ] Automation service accounts excluded from interactive login
- [ ] Quarterly access review for API clients

---

## Priority Implementation Roadmap

| Phase | Use Cases | Timeline |
|-------|-----------|----------|
| **1** | Webhook→case, CMDB reconcile, health remediate | Weeks 1–4 |
| **2** | Auto-contain (guarded), IOC feed, cloud tagging | Weeks 5–8 |
| **3** | GitOps IOA, change-driven exclusions | Weeks 9–12 |
| **4** | Hunt automation, GRC reporting, full SOAR RTR | Weeks 13+ |

---

*Use [FalconPy](https://github.com/CrowdStrike/falconpy) (official SDK) for production Python integrations. Validate all API endpoints against your tenant's API documentation — operations and scopes vary by subscription tier.*
