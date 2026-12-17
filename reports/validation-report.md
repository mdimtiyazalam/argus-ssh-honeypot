# ARGUS — Testing and Validation Report

**Author:** Md Imtiyaz  
**Project:** SSH Honeypot Threat Detection  
**Testing Environment:** Isolated Virtual Lab  
**Date:** December 2026

## 1. Introduction

This report documents the testing and validation performed during the development of ARGUS.

The purpose of testing was to verify that the individual components worked correctly and that the complete system could collect SSH activity, generate security alerts and present useful information through the investigation dashboard.

Testing was performed throughout development rather than only after completing the project.

All network activity was generated within an authorized virtual lab.

## 2. Testing Objectives

The main testing objectives were to:

- Verify TCP and SSH communication.
- Validate structured security event logging.
- Verify concurrent connection handling.
- Test detection rule thresholds.
- Validate rolling time window behaviour.
- Verify alert generation and storage.
- Test dashboard statistics and API responses.
- Validate investigation functionality.
- Verify network access restrictions.
- Test connection timeouts and resource cleanup.
- Confirm detection output reproducibility.
- Verify sensitive file permissions.

## 3. Testing Environment

| Component | Configuration |
|---|---|
| Host operating system | Windows |
| Virtualization platform | VMware |
| Honeypot operating system | Ubuntu Server |
| Testing operating system | Kali Linux |
| Network configuration | Host-only |
| Network subnet | 192.168.195.0/24 |
| Honeypot IP address | 192.168.195.130 |
| Testing machine IP address | 192.168.195.131 |
| Honeypot port | TCP 2222 |
| Dashboard address | 127.0.0.1:5000 |
| Python version | 3.12.3 |
| Paramiko version | 5.1.0 |
| Flask version | 3.1.3 |

The host-only network provided an isolated environment for controlled SSH testing.

![Ubuntu Network Verification](../screenshots/01-lab-environment/09-ubuntu-isolated-network-verification.png)

![Kali Network Verification](../screenshots/01-lab-environment/10-kali-isolated-network-verification.png)

## 4. Testing Methodology

Testing was divided into several stages.

| Stage | Purpose |
|---|---|
| Component testing | Verify individual functions and modules |
| Integration testing | Verify communication between project components |
| Controlled SSH testing | Generate actual network and authentication events |
| Detection testing | Verify rule thresholds and alert generation |
| Security testing | Verify firewall restrictions and resource protection |
| Frontend testing | Verify dashboard presentation and interactions |
| Final validation | Verify recorded data and reproducibility |

Python validation scripts were used alongside manual testing from Kali Linux.

The test scripts are available in the repository's `tests/` directory.

## 5. Honeypot Functional Testing

### 5.1 TCP Communication

Initial testing verified that the Python TCP server could accept connections from the authorized testing machine.

The socket implementation was progressively extended to support concurrent connections and SSH protocol handling.

**Result:** Passed.

### 5.2 SSH Authentication Testing

SSH connections were initiated from Kali Linux using test usernames and dummy passwords.

Expected behaviour:

- The honeypot accepts the network connection.
- SSH negotiation takes place.
- The attempted username is recorded.
- Authentication is rejected.
- The connection is closed.
- Relevant events are stored in the event log.

The honeypot successfully recorded authentication attempts without allowing successful login.

![SSH Authentication Test](../screenshots/02-honeypot-logging/argus-final-ssh-authentication-test.png)

**Result:** Passed.

### 5.3 Concurrent Connection Testing

Multiple connections were established to verify that the honeypot could handle separate clients without waiting for each previous connection to finish.

Concurrent connection testing confirmed that multiple connection workers could operate independently and release resources after completion.

![Concurrent Connection Handling](../screenshots/02-honeypot-logging/argus-concurrent-connection-handling.png)

**Result:** Passed for the tested concurrent connections.

## 6. Event Logging Validation

The event logging component was tested to verify that security events were stored in valid JSON Lines format.

Validation covered:

- JSON record structure.
- Event timestamps.
- Unique session identifiers.
- Source IP addresses and ports.
- Authentication event information.
- Connection errors.
- Connection closure records.
- Session event sequences.

The final event dataset contained 89 valid JSON records.

![Live Event Logging](../screenshots/02-honeypot-logging/argus-final-live-event-logging.png)

### 6.1 Final Session Validation

The final session validation was performed using:

```bash
python -m tests.log_validation_demo
```

The validation script grouped recorded events by session identifier and checked the implemented session validation conditions.

| Metric | Result |
|---|---:|
| Valid JSON records | 89 |
| Unique sessions | 29 |
| Failed authentication attempts | 25 |
| Connection errors | 6 |
| Valid sessions | 29 |
| Invalid sessions | 0 |

All 29 sessions passed the implemented validation checks.

![Log Validation](../screenshots/02-honeypot-logging/argus-final-log-validation.png)

The screenshot was captured during development and may contain an earlier dataset. The final results in this report reflect the subsequent validation of all 89 events.

**Result:** Passed.

## 7. Detection Rule Validation

The detection engine was tested using controlled event datasets and actual SSH activity generated within the lab.

All detection rules use a 60-second rolling time window and aggregate relevant activity by source IP address.

### 7.1 SSH-001 — Repeated Authentication Failures

| Property | Configuration |
|---|---|
| Rule ID | SSH-001 |
| Severity | HIGH |
| Threshold | 5 failed authentication attempts |
| Detection window | 60 seconds |

The rule was tested to verify that repeated authentication failures from the same source generated an alert when the configured threshold was reached.

![SSH-001 Detection](../screenshots/03-threat-detection/ssh-001-live-alert-detection.png)

**Result:** Passed.

### 7.2 SSH-002 — Multiple Username Attempts

| Property | Configuration |
|---|---|
| Rule ID | SSH-002 |
| Severity | MEDIUM |
| Threshold | 3 distinct usernames |
| Detection window | 60 seconds |

The rule was tested to verify that distinct usernames were counted correctly.

Repeated attempts using the same username do not increase the distinct username count.

![SSH-002 Detection](../screenshots/03-threat-detection/ssh-002-live-alert-detection.png)

**Result:** Passed.

### 7.3 SSH-003 — Rapid Connection Attempts

| Property | Configuration |
|---|---|
| Rule ID | SSH-003 |
| Severity | MEDIUM |
| Threshold | 5 connections |
| Detection window | 60 seconds |

The rule was tested to verify that repeated connections from the same source generated an alert when the configured connection threshold was reached.

![SSH-003 Detection](../screenshots/03-threat-detection/ssh-003-live-detection-validation.png)

**Result:** Passed.

### 7.4 Rolling Window Validation

The rolling window implementation was tested to verify that older events were removed before evaluating detection thresholds.

This prevents events separated by longer periods from being incorrectly combined into a single detection window.

**Result:** Passed.

### 7.5 Detection Rule Summary

| Rule | Expected Behaviour | Result |
|---|---|---|
| SSH-001 | Detect repeated authentication failures | Passed |
| SSH-002 | Detect multiple distinct username attempts | Passed |
| SSH-003 | Detect rapid connection attempts | Passed |

Passing these tests confirms the implemented rule behaviour under the tested conditions. It does not establish a general detection accuracy rate against real-world attacks.

## 8. Detection Pipeline Integration

The detection pipeline was tested to verify the complete workflow from event loading to alert storage.

Testing covered:

- Valid event loading.
- Invalid event handling.
- Chronological event sorting.
- Detection rule execution.
- Alert generation.
- Alert file replacement.
- Preservation of existing alert output when processing fails.

![Detection Pipeline Validation](../screenshots/03-threat-detection/argus-final-detection-pipeline-validation.png)

| Validation | Result |
|---|---|
| Alert storage validation | 8/8 passed |
| Detection pipeline validation | 6/6 passed |

**Result:** Passed.

## 9. Dashboard Backend Validation

The Flask backend was tested to verify that recorded events and alerts could be loaded, validated and converted into dashboard statistics.

Testing covered:

- Event and alert loading.
- Security statistics.
- Severity distribution.
- Detection rule distribution.
- Source IP aggregation.
- Username aggregation.
- Activity timelines.
- Empty dataset handling.
- Invalid data handling.

![Dashboard Backend Validation](../screenshots/07-final-validation/argus-final-dashboard-backend-validation.png)

The selected dashboard backend validation script reported five successful checks.

**Result:** 5/5 passed.

## 10. Investigation API Validation

The investigation API was tested to verify that individual security records could be retrieved and investigated.

The following categories were tested:

| Category | Result |
|---|---|
| Connections | Passed |
| Authentications | Passed |
| Alerts | Passed |
| Sources | Passed |
| Sessions | Passed |
| Events | Passed |
| Errors | Passed |
| Closures | Passed |

Additional testing covered individual session details, source IP details, empty datasets, invalid requests, nonexistent records and simulated internal data-loading failures.

### 10.1 API Validation Summary

| Test Category | Passed |
|---|---:|
| Investigation record categories | 8 |
| Inspection and enrichment | 3 |
| Empty dataset handling | 8 |
| Invalid and nonexistent records | 4 |
| Internal failure handling | 4 |
| Total | 27 |

![Investigation API Validation](../screenshots/07-final-validation/argus-final-investigation-api-validation.png)

**Result:** 27/27 passed.

## 11. Dashboard Frontend Validation

The dashboard was manually tested to verify that security information was displayed correctly and that investigation workflows behaved as expected.

### 11.1 Dashboard Statistics

The dashboard statistics were compared with recorded event and alert data.

![Final Dashboard Integration](../screenshots/04-dashboard/argus-final-live-data-integration.png)

**Result:** Passed.

### 11.2 Alert Inspection

Individual alerts were opened to verify the presentation of detection rules, severity, source IP addresses and associated evidence.

![Alert Inspection](../screenshots/05-investigation/argus-final-live-alert-inspection.png)

![Alert Evidence](../screenshots/05-investigation/argus-final-live-alert-evidence.png)

**Result:** Passed.

### 11.3 Session Investigation

Individual SSH sessions were inspected to verify that related events were grouped and presented correctly.

![Session Inspection](../screenshots/05-investigation/argus-final-live-session-inspection.png)

**Result:** Passed.

### 11.4 Source Investigation

Source IP investigation was tested to verify that related activity, sessions and alerts could be examined together.

![Source Investigation](../screenshots/05-investigation/argus-final-source-investigation-overview.png)

**Result:** Passed.

### 11.5 Search and Filtering

Search functionality and combined alert filtering were tested using recorded investigation data.

![Combined Alert Filtering](../screenshots/05-investigation/argus-alert-combined-filtering.png)

**Result:** Passed.

### 11.6 Context-Aware Navigation

Navigation between alerts, source details and session details was tested to verify that users could return to the appropriate previous investigation view.

![Context-Aware Navigation](../screenshots/05-investigation/argus-final-context-aware-navigation.png)

**Result:** Passed.

### 11.7 Responsive Design

The dashboard was tested using desktop and mobile viewport layouts.

![Responsive Dashboard](../screenshots/04-dashboard/argus-responsive-mobile-overview.png)

**Result:** Passed for the tested layouts.

## 12. Network Security Validation

### 12.1 Firewall Configuration

UFW was configured to restrict incoming network connections.

The firewall permitted management SSH connections from the Windows host and honeypot connections from the Kali Linux testing machine.

![Firewall Configuration](../screenshots/06-security-hardening/argus-firewall-configuration.png)

### 12.2 Network Access Testing

| Test | Expected Result | Observed Result |
|---|---|---|
| Windows host to management SSH | Allowed | Allowed |
| Kali Linux to honeypot port | Allowed | Allowed |
| Kali Linux to management SSH | Blocked | Blocked |
| Kali Linux to dashboard port | Blocked | Blocked |
| Authorized dashboard port forwarding | Accessible | Accessible |

Firewall logs were also reviewed to confirm blocked connection attempts.

![Firewall Block Validation](../screenshots/06-security-hardening/argus-firewall-block-validation.png)

**Result:** Passed.

## 13. Resource Protection Validation

### 13.1 SSH Negotiation Timeout

Incomplete SSH connections were used to verify that the server did not retain connection resources indefinitely.

The configured SSH negotiation timeout was 10 seconds.

![SSH Negotiation Timeout](../screenshots/06-security-hardening/argus-ssh-negotiation-timeout.png)

**Result:** Passed.

### 13.2 Session Timeout

An established SSH transport was used to verify that the configured 30-second post-negotiation session timeout was enforced.

Connection cleanup was checked after the timeout.

**Result:** Passed.

### 13.3 Concurrent Connection Capacity

The bounded semaphore was tested to verify that:

- The configured 20 connection slots could be acquired.
- An additional acquisition attempt was rejected when capacity was exhausted.
- Released slots could be acquired again.

![Semaphore Capacity Verification](../screenshots/06-security-hardening/argus-semaphore-capacity-verification.png)

This was an in-process semaphore validation. It was not a full network-based test involving 21 simultaneous SSH connections.

**Result:** Passed for the implemented capacity test.

### 13.4 Resource Cleanup

Connection cleanup was examined after individual connections, concurrent connections and timeout conditions.

The testing confirmed that connection resources were released under the observed conditions.

![Resource Protection](../screenshots/06-security-hardening/argus-honeypot-resource-protection.png)

**Result:** Passed.

## 14. Dependency Security Validation

Python dependencies were reviewed for known vulnerabilities during development.

Identified dependency vulnerabilities were addressed, and a subsequent vulnerability scan was performed.

![Vulnerability Remediation Comparison](../screenshots/01-lab-environment/34-vulnerability-remediation-comparison.png)

![Post-Remediation Vulnerability Scan](../screenshots/01-lab-environment/32-post-remediation-vulnerability-scan.png)

The post-remediation scan reported no known vulnerabilities at the time of testing.

Dependency consistency was also checked using:

```bash
python -m pip check
```

No broken dependency requirements were reported.

These results reflect the installed dependency versions and available vulnerability information at the time of testing. They do not guarantee that the application or its dependencies are free from all security vulnerabilities.

## 15. Sensitive File Permission Validation

The final file permission check was performed using:

```bash
stat -c '%a %n' \
    config/keys \
    config/keys/ssh_host_rsa_key \
    logs \
    logs/events.jsonl \
    logs/alerts.jsonl
```

| Resource | Expected Permission | Observed Permission |
|---|---|---|
| SSH key directory | 700 | 700 |
| Private SSH host key | 600 | 600 |
| Log directory | 700 | 700 |
| Event log | 600 | 600 |
| Alert log | 600 | 600 |

All observed permissions matched the expected configuration.

**Result:** Passed.

## 16. Detection Reproducibility Validation

A final reproducibility test was performed to verify that processing the same event dataset generated identical alert output.

The SHA-256 hash of the existing alert file was calculated before running the detection engine.

The detection engine was then executed again:

```bash
python -m detection.detection_engine
```

After execution, the SHA-256 hash of the regenerated alert file was calculated.

### 16.1 Results

| Metric | Result |
|---|---|
| Input event records | 89 |
| Generated alerts | 6 |
| Previous SHA-256 | 5bc7bd3bd3b9afdb68c70e8c24eb45abbc5b6fb5a1cfc1257c0639bcbf6eb7e2 |
| Current SHA-256 | 5bc7bd3bd3b9afdb68c70e8c24eb45abbc5b6fb5a1cfc1257c0639bcbf6eb7e2 |
| Hash comparison | Identical |

The matching hashes confirmed that the regenerated alert file was byte-for-byte identical to the previous output for the tested dataset.

**Result:** Passed.

## 17. Final Recorded Results

### 17.1 Security Event Distribution

| Event Type | Count |
|---|---:|
| Connection received | 29 |
| Authentication failed | 25 |
| Connection error | 6 |
| Connection closed | 29 |
| Total | 89 |

### 17.2 Alert Severity Distribution

| Severity | Count |
|---|---:|
| Critical | 0 |
| High | 1 |
| Medium | 5 |
| Low | 0 |
| Total | 6 |

### 17.3 Detection Rule Distribution

| Rule | Alerts |
|---|---:|
| SSH-001 | 1 |
| SSH-002 | 4 |
| SSH-003 | 1 |
| Total | 6 |

### 17.4 Targeted Username Distribution

| Username | Attempts | Percentage |
|---|---:|---:|
| root | 12 | 48% |
| testuser | 4 | 16% |
| admin | 3 | 12% |
| argus-test | 2 | 8% |
| argus-admin | 2 | 8% |
| argus-user | 2 | 8% |
| Total | 25 | 100% |

All recorded events originated from controlled testing within the isolated lab.

The username distribution reflects the selected test activity and should not be interpreted as a measurement of real-world attacker behaviour.

## 18. Selected Validation Summary

| Validation Area | Result |
|---|---|
| TCP communication | Passed |
| SSH authentication monitoring | Passed |
| Concurrent connection handling | Passed |
| Structured event logging | Passed |
| Final session validation | 29/29 passed |
| SSH-001 detection | Passed |
| SSH-002 detection | Passed |
| SSH-003 detection | Passed |
| Alert storage validation | 8/8 passed |
| Detection pipeline validation | 6/6 passed |
| Dashboard backend validation | 5/5 passed |
| Investigation API validation | 27/27 passed |
| Dashboard investigation workflows | Passed |
| Firewall access restrictions | Passed |
| SSH negotiation timeout | Passed |
| Session timeout | Passed |
| Semaphore capacity validation | Passed |
| Sensitive file permissions | Passed |
| Detection reproducibility | Passed |

These results describe the selected tests performed during development. They do not represent a complete security certification or production readiness assessment.

## 19. Testing Evidence

The repository contains 29 selected screenshots organized into seven categories.

| Evidence Category | Location |
|---|---|
| Lab environment | [View evidence](../screenshots/01-lab-environment/) |
| Honeypot and logging | [View evidence](../screenshots/02-honeypot-logging/) |
| Threat detection | [View evidence](../screenshots/03-threat-detection/) |
| Dashboard | [View evidence](../screenshots/04-dashboard/) |
| Investigation | [View evidence](../screenshots/05-investigation/) |
| Security hardening | [View evidence](../screenshots/06-security-hardening/) |
| Final validation | [View evidence](../screenshots/07-final-validation/) |

Screenshots were captured at different stages of development. Earlier screenshots may contain different event and alert counts from the final dataset.

The original runtime logs and private SSH host key are excluded from the repository.

## 20. Testing Limitations

The following limitations should be considered when interpreting the validation results:

- Testing was limited to an isolated virtual lab.
- Recorded activity originated from a single testing source IP address.
- Public internet attack traffic was not collected.
- Large-scale performance and stress testing were not performed.
- Semaphore capacity was verified through an in-process test rather than a full network saturation test.
- Detection accuracy against diverse real-world attack datasets was not measured.
- False-positive and false-negative rates were not formally evaluated.
- Long-term storage and log retention behaviour were not evaluated.
- A completely fresh installation was not independently tested.
- No independent penetration test or external security audit was performed.

## 21. Conclusion

The testing performed during the development of ARGUS confirmed that the implemented components worked together under the tested lab conditions.

The honeypot successfully recorded SSH activity, the detection engine generated alerts according to its configured rules, and the dashboard presented recorded information for investigation.

The final dataset contained 89 security events across 29 sessions and generated six alerts. All 29 sessions passed the implemented validation checks.

The final reproducibility test also confirmed that processing the same recorded dataset produced identical alert output.

Through this project, I gained practical experience in testing network applications, validating security data, developing detection rules and investigating suspicious activity.

ARGUS remains an educational cybersecurity project intended for authorized testing and further development.

Implementation details are available in the [Technical Report](technical-report.md).

Additional project information is available in the [README](../README.md).