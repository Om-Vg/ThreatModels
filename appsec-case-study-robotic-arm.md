# Case Study: Securing an AWS-Connected Robotic Arm Control Application

**Project codename:** ArmGuard
**Type:** Self-directed security engineering case study (portfolio project)
**Domain:** Manufacturing / Industrial IoT (IIoT) — application security, cloud architecture, OT/IT convergence
**Scope of this write-up:** ideation → vendor vetting → AWS architecture → threat modeling → compliance → system integration → access model → penetration testing → solution outline → risk register

---

## 1. Ideation & Problem Framing

**Scenario:** A mid-size manufacturing plant runs a six-axis robotic arm cell (weld/pick-and-place) on the shop floor. Operations wants a web-based monitoring and control application so supervisors can watch cycle status, review production metrics, push approved program changes, and get alerted on anomalies — without walking to the cell controller every time. The existing environment is a classic air-gapped-in-name-only OT network: a PLC drives the arm, a local HMI shows status, and a Windows engineering workstation runs vendor software that a handful of people RDP into.

**Business drivers:**
- Real-time visibility for supervisors and off-shift managers
- Faster root-cause analysis when the cell stops (fewer unplanned floor visits)
- A foundation for predictive maintenance (vibration/cycle-time trending)

**Non-negotiable constraint set by the security review before any design work started:**
- The application may **read** telemetry and **request** parameter/program changes.
- It may **never** be the sole path to a safety-critical stop or motion command. E-stop stays hardwired.
- No design proceeds until threat modeling and a risk register exist — not after.

This constraint set is the actual starting point of the project. Everything below exists to protect it.

---

## 2. Vendor Vetting

Three vendor categories needed evaluation before architecture could be finalized: the robot controller/edge gateway vendor, the cloud platform, and the security tooling stack.

| Category | Vendor evaluated for | Key vetting criteria | Disqualifying red flags |
|---|---|---|---|
| Robot controller / edge gateway | Firmware update mechanism, OPC-UA/Modbus support | Signed firmware, published SBOM, IEC 62443-4-1 process certification, patch cadence (target: <90 days for critical CVEs), documented safety-function isolation | Firmware updates over plaintext FTP; no CVE disclosure history; safety I/O routed through the same network stack as telemetry |
| Cloud platform | AWS (pre-selected per requirement) | Shared responsibility model clarity, IEC 62443 / ISO 27001 alignment of the platform, region/data-residency options in India, service-level support for IoT workloads | N/A — platform was fixed; vetting instead focused on which AWS services met the segmentation and audit requirements |
| Security tooling | SAST/DAST, CSPM, container scanning, NDR | API-first (automatable in CI/CD), on-prem/edge deployment option for the gateway layer, false-positive rate on prior evaluations | Cloud-only agents that can't run at the edge; vendors unwilling to share a sample SBOM of their own product |

A short scorecard (weighted: security posture 40%, integration effort 25%, cost 20%, support SLA 15%) was used to compare two robot-controller vendors and two edge-gateway options. The losing vendor in each category is documented with the specific criterion it failed, not just a pass/fail — that record is what makes a re-review six months later fast instead of starting from zero.

---

## 3. Architecture

### 3.1 Design principle

Everything above the Purdue Level 2 boundary (SCADA/HMI) is cloud-connected. Everything at or below it is not directly reachable from the cloud — the edge gateway is a one-directional-by-default relay, and the one command path that exists (parameter/program push) is mediated, authenticated, rate-limited, and logged at every hop.

### 3.2 High-level architecture

```mermaid
flowchart LR
    subgraph OT["OT Floor — Purdue L0-L2"]
        ARM[Robotic Arm]
        PLC[Safety PLC]
        ESTOP[Hardwired E-Stop]
        HMI[Local HMI]
        ARM --- PLC
        PLC --- ESTOP
        PLC --- HMI
    end

    subgraph EDGE["Edge — Purdue L3 / IT-OT DMZ"]
        GW[Edge Gateway<br/>AWS IoT Greengrass]
        PROTO[Protocol Translator<br/>OPC-UA/Modbus to MQTT]
        PLC -- OPC-UA --> PROTO
        PROTO --> GW
    end

    subgraph AWS["AWS — Cloud"]
        IOTCORE[AWS IoT Core]
        KIN[Kinesis Data Streams]
        LAM[Lambda: validation and anomaly checks]
        DDB[(DynamoDB: device state)]
        S3[(S3: raw telemetry)]
        APIGW[API Gateway]
        COG[Cognito: auth and MFA]
        ECS[ECS Fargate: operator dashboard]
        QS[QuickSight: reporting]
        KMS[KMS]
        SEC[Secrets Manager]
        GD[GuardDuty / Security Hub]
        WAF[WAF]
        CT[CloudTrail]
    end

    GW -- MQTT/TLS --> IOTCORE
    IOTCORE --> KIN --> LAM
    LAM --> DDB
    LAM --> S3
    LAM -.approved command.-> IOTCORE
    IOTCORE -.command.-> GW
    ECS --> APIGW --> LAM
    COG --> APIGW
    ECS --> QS
    WAF --> APIGW
    KMS -.encrypts.-> S3
    KMS -.encrypts.-> DDB
    SEC -.credentials.-> LAM
    GD -.monitors.-> AWS
    CT -.audits.-> AWS
```

### 3.3 Component notes

- **AWS IoT Greengrass at the edge** — runs the local Lambda functions that do first-pass validation, so a cloud outage doesn't turn into a floor-visibility outage; it also enforces the MQTT topic ACLs that decide what the gateway is even allowed to publish or subscribe to.
- **One-directional telemetry, mediated commands** — telemetry flows OT → cloud continuously. The only cloud → OT traffic is a signed, schema-validated "parameter change request" that a Lambda function checks against an allow-list before it's even placed on the command topic — and the edge gateway independently re-validates it before handing it to the protocol translator.
- **No direct cloud-to-PLC path.** The API Gateway → Lambda → IoT Core → Gateway chain is the only route, and each hop authenticates the previous one (SigV4 for AWS-internal calls, mTLS for the gateway↔IoT Core leg, Cognito-issued JWT for the dashboard user).
- **KMS + Secrets Manager** hold all keys and credentials; nothing is embedded in the Greengrass component or the dashboard container image (checked in CI via the secret-scanner tool built for this portfolio).
- **GuardDuty + Security Hub** give a single pane for both cloud-native threat detection and the CSPM findings; **CloudTrail** is the audit trail that the risk register's "detective control" column keeps pointing back to.

---

## 4. Threat Modeling (STRIDE, applied per component)

**Primary assets:** command/parameter-change messages, telemetry stream, device/firmware credentials, the dashboard session token, the historical production dataset in S3.

**Threat actors considered:** external attacker via the public dashboard or API, a compromised vendor remote-support account, a malicious or careless insider with dashboard access, and a supply-chain compromise of the edge gateway firmware or a container image.

| STRIDE category | Component | Example threat | Mitigation |
|---|---|---|---|
| Spoofing | Dashboard login | Credential-stuffed operator account | Cognito MFA, adaptive risk-based auth, no shared accounts |
| Tampering | Command path | Injected/modified parameter-change payload | Schema validation + signature check at Lambda, second validation at the edge gateway, allow-listed parameter ranges |
| Repudiation | All command actions | Operator denies pushing a bad change | CloudTrail + application-level audit log correlated by request ID, immutable (S3 Object Lock) |
| Information disclosure | Telemetry store | Overly broad S3 bucket policy exposes production data | Bucket policy scoped to specific roles, KMS encryption, Macie scan for unexpected sensitive-data patterns |
| Denial of service | IoT Core / API Gateway | Flood of command requests stalls legitimate traffic | API Gateway throttling, IoT Core per-device quota, WAF rate-based rules |
| Elevation of privilege | IAM roles | Over-permissioned Lambda execution role used to pivot | Least-privilege IAM per function, permission boundaries, Access Analyzer run in CI |

**Illustrative attack tree — cloud credential compromise:**

1. Attacker phishes a developer's AWS credentials →
2. Assumes an over-permissioned IAM role →
3. Modifies the command-validation Lambda to widen the allow-list →
4. Pushes a malicious parameter change through the (now-compromised) validated path →

**Why this doesn't reach the arm unsafely:** the edge gateway independently re-validates against its own local allow-list (defense in depth, not a single trust boundary), and any motion-safety function is on the hardwired PLC/E-stop circuit that the network path never touches. The attack tree still "succeeds" at step 4 in a lab sense — the point of drawing it out is that steps 1–3 are exactly what least-privilege IAM, MFA, and CI-based Access Analyzer checks are meant to stop early, and step 4 is what the edge-side re-validation and physical safety isolation are meant to catch if they don't.

---

## 5. Compliance Mapping

| Framework | Relevance here |
|---|---|
| **IEC 62443** | Zones-and-conduits model maps directly onto the Purdue-level diagram above; target Security Level (SL) assigned per zone, highest at the OT floor |
| **ISO 27001** | ISMS scope covers the cloud application, edge gateway management, and the vendor-access process |
| **NIST CSF** | Used as the outcome-level checklist (Identify/Protect/Detect/Respond/Recover) layered over the more prescriptive IEC 62443 controls |
| **AWS Well-Architected — Security Pillar** | Design review checkpoint for the cloud-native half of the architecture |
| **India DPDP Act, 2023** | Scoped in even though telemetry is largely operational, not personal data — operator identity and access logs count as personal data and were treated accordingly |
| **ISO 10218 / ISO/TS 15066** (robot safety) | Not a security standard, but the explicit boundary this whole design respects — security controls are scoped to never become the safety function |

---

## 6. System Integration

The IT/OT boundary is drawn using the Purdue model, with the edge gateway sitting in a dedicated DMZ segment rather than bridging OT and IT directly:

- **L0–L1** — the arm and PLC. No IP connectivity beyond the local fieldbus.
- **L2** — local HMI, reads from the PLC directly.
- **L3 / DMZ** — the edge gateway and protocol translator. This is the only node with a leg in both the OT VLAN and a route out to the internet (via a locked-down NAT gateway with an explicit egress allow-list to AWS IoT Core endpoints only).
- **L4/L5** — the AWS environment.

Protocol translation (OPC-UA/Modbus → MQTT) happens *at* the L3 boundary, not before it, so nothing upstream of the gateway needs to speak a cloud-native protocol. Firewall rules between L2 and L3 are default-deny, with the only permitted flows being the specific OPC-UA tags the application actually needs — not a blanket PLC-to-gateway trust relationship.

---

## 7. Access Model

| Role | Access | Controls |
|---|---|---|
| Operator | Dashboard read + request parameter change (requires supervisor approval) | Cognito MFA, scoped IAM via role-based Cognito group, no direct AWS console access |
| Supervisor | Approve/reject parameter-change requests, view all telemetry | MFA, approval action logged with justification field |
| Maintenance engineer | Edge gateway config (via Systems Manager Session Manager, not SSH) | Just-in-time access request, session recorded, auto-expires |
| Vendor remote support | Time-boxed access to a specific gateway component only | PAM broker, session recording, automatic revocation, no standing credentials |
| Security admin | IAM, KMS, Security Hub | Hardware key MFA, break-glass procedure with mandatory post-incident review |
| Auditor | Read-only CloudTrail/Security Hub/Config | No write access anywhere |

Every role follows least privilege by default; nothing here is a shared account, and vendor access specifically is never standing — it's requested, time-boxed, and recorded, which was one of the harder integration points because the original vendor support process assumed a permanent VPN credential.

---

## 8. Penetration Testing

**Scope (explicitly excludes live control of the physical arm — safety, not just convenience):**
- Cloud environment configuration (IAM, S3, IoT Core policies) — reviewed with Prowler and ScoutSuite, manually validated
- Operator dashboard web application and API — Burp Suite Pro, OWASP ZAP
- IoT device provisioning and MQTT topic ACL enforcement
- Edge gateway hardening (patch level, exposed services, credential storage)
- Vendor remote-access workflow (process/social-engineering review, not a live phishing test)

**Illustrative findings (representative of this class of engagement):**
1. An IAM role attached to the telemetry Lambda had `s3:*` instead of scoped `s3:GetObject`/`PutObject` on the specific bucket — classic over-permissioning caught by Access Analyzer, not by manual review.
2. MQTT topic ACLs allowed a device certificate to subscribe to another cell's command topic — a segmentation gap that only showed up once a second robotic cell was added to the test environment.
3. The parameter-change API endpoint had no server-side rate limit, relying only on the WAF's default rule — a targeted burst could still get through before the WAF rule triggered.
4. Dashboard session tokens didn't rotate on privilege escalation (operator → supervisor approval flow), which would let a stolen operator token approve its own escalation request in a narrow race condition.

Each finding maps to a risk register entry below, not just a "fixed/not fixed" checkbox — likelihood, impact, and owner are tracked the same way a client engagement would track them.

---

## 9. Solution Outline / Remediation Roadmap

| Phase | Focus | Representative items |
|---|---|---|
| 0 — Immediate | Close the highest-severity pentest findings | Scope down the S3 IAM policy, fix MQTT ACL segmentation, add API Gateway per-key rate limiting |
| 1 — Foundational | Segmentation and logging maturity | Enforce DMZ firewall allow-lists, centralize CloudTrail + edge gateway logs into one pipeline, S3 Object Lock on audit logs |
| 2 — Pipeline | Shift security left | Integrate SAST (Checkmarx/SonarQube) and container scanning (Aqua Security) into the dashboard's CI/CD, block on critical findings |
| 3 — Detection | Continuous monitoring | GuardDuty + Security Hub tuned to environment, NDR at the IT/OT DMZ boundary, alert routing to the same on-call process as production issues |
| 4 — Assurance | Keep it honest over time | Quarterly tabletop exercise against the attack tree in Section 4, annual third-party pentest, vendor re-vetting cadence tied to the scorecard from Section 2 |

---

## 10. Risk Register

| ID | Risk | Category | Likelihood | Impact | Inherent Risk | Mitigation | Residual Risk | Owner |
|---|---|---|---|---|---|---|---|---|
| R-01 | Over-permissioned IAM role enables lateral movement | Elevation of privilege | Medium | High | High | Least-privilege policy + Access Analyzer in CI | Low | Cloud security lead |
| R-02 | MQTT topic ACL gap allows cross-cell command visibility | Information disclosure / Tampering | Medium | High | High | Per-device topic scoping, tested on every new cell onboarded | Low | Platform engineering |
| R-03 | No rate limiting on parameter-change API | Denial of service | Medium | Medium | Medium | API Gateway usage plans + WAF rate rules | Low | App security |
| R-04 | Vendor remote-access credential becomes standing/permanent over time | Spoofing / Elevation of privilege | Medium | High | High | PAM broker with mandatory expiry, quarterly access review | Low | IT/OT integration lead |
| R-05 | Firmware update path on the edge gateway is unsigned or unverified | Tampering | Low | High | Medium | Signed-firmware requirement enforced at vendor vetting stage | Low | Vendor management |
| R-06 | Dashboard session token doesn't rotate on privilege escalation | Elevation of privilege | Low | Medium | Medium | Token rotation on any privilege-changing action | Low | App security |
| R-07 | Telemetry S3 bucket accessible beyond intended roles | Information disclosure | Low | Medium | Medium | Bucket policy scoping + Macie monitoring | Low | Cloud security lead |

---

## 11. Notes for a Reviewer

This is a self-directed lab exercise, not a client deliverable — the manufacturing scenario, findings, and risk register are illustrative rather than pulled from a real engagement. The intent is to show the full arc a real engagement would follow: constraints set before design starts, vendor decisions documented with reasons (not just outcomes), an architecture that treats the OT/IT boundary as a real trust boundary rather than a firewall rule, a threat model that traces all the way to *why* a compromise still doesn't reach the physical safety function, and a risk register that a security program could actually operate against — not just a one-time report.
