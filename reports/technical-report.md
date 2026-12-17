# ARGUS — Technical Report

**Author:** Md Imtiyaz  
**Project:** SSH Honeypot Threat Detection  
**Development Environment:** Ubuntu Server and Kali Linux  
**Project Type:** Cybersecurity Research and Development  
**Date:** December 2026

## 1. Introduction

ARGUS is a custom SSH honeypot and threat detection system that I developed to understand how network activity can be collected, processed and investigated from a cybersecurity perspective.

The main purpose of this project was to understand the internal working of security monitoring systems rather than simply installing and configuring an existing honeypot.

The project includes network programming, SSH protocol handling, concurrent connection management, structured logging, detection engineering, backend development and security investigation.

## 2. System Architecture

![ARGUS Architecture](../diagrams/argus-architecture.svg)

ARGUS is divided into five main components:

- SSH honeypot
- Structured event logger
- Threat detection engine
- Flask backend and REST API
- Investigation dashboard

Each component has a separate responsibility. This modular approach makes the project easier to understand, maintain, test and extend.

The honeypot collects activity, the event logger stores it, the detection engine identifies suspicious patterns, and the dashboard presents the results for investigation.

## 3. Network Architecture

The project was developed using a VMware host-only network.

| Device | IP Address | Responsibility |
|---|---|---|
| Windows Host | 192.168.195.1 | Remote administration |
| Ubuntu Server | 192.168.195.130 | ARGUS hosting |
| Kali Linux | 192.168.195.131 | Controlled security testing |

The network uses the subnet `192.168.195.0/24`.

### Network Services

| Service | Port | Access |
|---|---:|---|
| Management SSH | TCP 22 | Windows host |
| SSH honeypot | TCP 2222 | Kali Linux |
| Flask dashboard | TCP 5000 | Localhost and authorized SSH forwarding |

The honeypot was separated from the management SSH service to prevent interference with normal server administration.

The dashboard was bound to the loopback interface to prevent direct access from the testing machine.

## 4. SSH Honeypot Implementation

**Source file:** `honeypot/ssh_server.py`

### 4.1 TCP Socket Communication

The honeypot uses Python's socket library to establish a TCP server.

An IPv4 stream socket is created using `AF_INET` and `SOCK_STREAM`.

The server performs the following operations:

1. Creates a TCP socket.
2. Binds the socket to the configured IP address and port.
3. Listens for incoming connections.
4. Accepts client connections.
5. Assigns accepted connections to individual worker threads.
6. Releases connection resources after processing.

The `SO_REUSEADDR` socket option is enabled to support easier server restarts.

### 4.2 SSH Protocol Handling

Paramiko is used to handle the SSH protocol.

A TCP connection alone does not provide SSH functionality. Paramiko provides the transport layer required for SSH negotiation, encryption and authentication handling.

The honeypot loads a locally generated RSA 3072-bit private host key.

The host key allows the server to identify itself during SSH negotiation.

Private host keys are excluded from version control and must be generated separately for each installation.

### 4.3 Authentication Monitoring

The `HoneypotServer` class extends Paramiko's `ServerInterface`.

The `get_allowed_auths()` method specifies password authentication as the supported authentication method.

The `check_auth_password()` method records authentication attempts and returns `paramiko.AUTH_FAILED`.

Every password authentication attempt is rejected.

The following authentication information is recorded:

- Source IP address
- Source port
- Attempted username
- Authentication method
- Authentication result
- Session identifier
- Timestamp

Passwords are deliberately not stored.

The honeypot does not provide an interactive shell or allow successful authentication.

## 5. Concurrent Connection Management

### 5.1 Multithreading

A separate worker thread handles each accepted connection.

Without concurrent processing, a single connection could prevent the server from handling additional clients until that connection finishes.

Multithreading allows multiple SSH sessions to be processed independently.

### 5.2 Bounded Semaphore

A bounded semaphore limits the number of active connection workers.

The maximum configured capacity is 20 concurrent connections.

Before creating a worker thread, the server attempts to acquire a semaphore slot without blocking.

If no slot is available, the connection is closed.

When a worker finishes, its semaphore slot is released through a `finally` block.

This mechanism reduces the risk of uncontrolled thread creation and excessive resource consumption.

### 5.3 Connection Timeouts

| Configuration | Value |
|---|---|
| TCP backlog | 10 |
| Maximum concurrent connections | 20 |
| SSH negotiation timeout | 10 seconds |
| Post-negotiation session timeout | 30 seconds |

The negotiation timeout prevents incomplete SSH handshakes from holding connection resources indefinitely.

The session timeout limits the duration of an established SSH transport after negotiation.

A monotonic clock is used to calculate the session deadline so that system clock adjustments do not directly affect the timeout calculation.

### 5.4 Resource Cleanup

Exception handling and nested `finally` blocks are used to close SSH transports and client sockets.

The connection worker releases its semaphore slot even if an exception occurs during processing.

These mechanisms improve resource management but do not make the honeypot immune to denial-of-service attacks.

## 6. Structured Event Logging

**Source file:** `honeypot/event_logger.py`

The event logger uses Python's logging library to store security events in JSON Lines format.

Each line represents an independent JSON object.

### 6.1 Event Types

| Event Type | Purpose |
|---|---|
| `connection_received` | Records a new connection |
| `authentication_failed` | Records a rejected authentication attempt |
| `connection_error` | Records a connection-handling error |
| `connection_closed` | Records connection termination |

### 6.2 Event Structure

The following is an illustrative authentication event:

```json
{
    "timestamp": "2026-12-17T08:00:00+00:00",
    "event_type": "authentication_failed",
    "session_id": "example-session-id",
    "source_ip": "192.168.195.131",
    "source_port": 45000,
    "username": "testuser",
    "authentication_method": "password",
    "result": "failed"
}
```

Actual session identifiers are generated using UUID version 4.

UTC timestamps provide a consistent time reference across recorded events.

Session identifiers allow multiple events belonging to the same SSH connection to be grouped together.

### 6.3 Log Storage

Events are stored in:

`logs/events.jsonl`

The logging directory is automatically created when the event logger is initialized.

Python's logging handler provides synchronized file-writing operations for concurrent logging within the process.

The event log uses append mode so that existing records are preserved when the honeypot restarts.

![Event Logging](../screenshots/02-honeypot-logging/argus-final-live-event-logging.png)

## 7. Threat Detection Engine

**Source files:**

- `detection/detection_engine.py`
- `detection/rules.py`

The detection engine converts recorded security events into alerts using predefined rules.

### 7.1 Event Validation

Before processing events, the detection engine validates:

- JSON syntax
- Required event fields
- Field data types
- Supported event types
- Source IP address format
- Timestamp format
- Timezone information
- Username fields for authentication events

Invalid records cause the detection process to report an error instead of silently processing unreliable data.

Validated events are sorted chronologically.

### 7.2 Source IP Aggregation

The detection engine maintains separate event queues for each source IP address.

Python's `defaultdict` and `deque` data structures are used to manage these queues.

A deque allows older events to be removed efficiently from the beginning of a queue.

Separating activity by source IP prevents unrelated sources from being combined into a single detection threshold.

### 7.3 Rolling Time Window

All three detection rules use a 60-second rolling time window.

When a relevant event is processed, the detection engine:

1. Identifies the source IP address.
2. Retrieves the corresponding event queue.
3. Removes events older than the configured time window.
4. Adds the current event.
5. Evaluates the detection threshold.
6. Generates an alert when the threshold condition is reached.

For example, five failed authentication attempts from the same source within 60 seconds satisfy the SSH-001 detection condition.

If older attempts fall outside the window, they are removed before the threshold is evaluated.

### 7.4 Detection Rules

#### SSH-001 — Repeated SSH Authentication Failures

| Property | Value |
|---|---|
| Severity | HIGH |
| Threshold | 5 failed authentication attempts |
| Time window | 60 seconds |
| Aggregation | Source IP |

This rule identifies repeated authentication failures that may indicate password guessing or brute-force activity.

An alert is generated when the event queue reaches the configured threshold.

![SSH-001 Detection](../screenshots/03-threat-detection/ssh-001-live-alert-detection.png)

#### SSH-002 — Multiple SSH Username Attempts

| Property | Value |
|---|---|
| Severity | MEDIUM |
| Threshold | 3 distinct usernames |
| Time window | 60 seconds |
| Aggregation | Source IP |

This rule identifies authentication attempts involving multiple usernames.

Python sets are used to count distinct usernames within the rolling window.

An alert is generated when the number of distinct usernames crosses the configured threshold.

This activity may indicate username guessing or account discovery attempts.

![SSH-002 Detection](../screenshots/03-threat-detection/ssh-002-live-alert-detection.png)

#### SSH-003 — Rapid SSH Connection Attempts

| Property | Value |
|---|---|
| Severity | MEDIUM |
| Threshold | 5 connections |
| Time window | 60 seconds |
| Aggregation | Source IP |

This rule identifies repeated SSH connections occurring within a short period.

It may help identify automated connection activity or repeated connection attempts.

![SSH-003 Detection](../screenshots/03-threat-detection/ssh-003-live-detection-validation.png)

### 7.5 Alert Generation

Generated alerts contain information such as:

- Alert timestamp
- Detection rule identifier
- Detection rule name
- Severity
- Source IP address
- Event count
- Detection window

SSH-002 alerts additionally include the distinct username count and the associated usernames.

Alerts are stored in:

`logs/alerts.jsonl`

### 7.6 Alert Storage and Reproducibility

The detection engine processes the complete recorded dataset each time it runs.

Instead of appending alerts to an existing file, it generates a replacement alert dataset.

Alerts are initially written to a temporary file in the output directory. After successful writing, the temporary file replaces the previous alert file.

This reduces the risk of leaving partially written alert output.

The final reproducibility test confirmed that processing the same 89 events produced an identical alert file containing six alerts.

## 8. Dashboard Backend

**Source files:**

- `dashboard/app.py`
- `dashboard/data_loader.py`
- `dashboard/investigation.py`

Flask provides the backend application and REST API.

The backend loads recorded events and alerts, validates the data and prepares it for presentation.

### 8.1 Data Validation

The dashboard validates event and alert records before calculating statistics.

Alert validation includes:

- Required fields
- Expected data types
- Supported severity levels
- Valid detection rule identifiers
- Valid source IP addresses
- Timezone-aware timestamps
- Positive event counts
- Username count consistency

This helps prevent malformed records from producing misleading dashboard statistics.

### 8.2 Statistical Aggregation

The backend calculates:

- Total recorded events
- Total SSH connections
- Failed authentication attempts
- Connection errors
- Closed connections
- Unique source IP addresses
- Alert severity distribution
- Detection rule distribution
- Frequently targeted usernames
- Source IP activity
- Hourly activity timelines
- Recent alerts

Python's `Counter` data structure is used for several aggregation operations.

### 8.3 REST API

The API separates backend data processing from frontend presentation.

| Endpoint | Responsibility |
|---|---|
| `/api/statistics` | Aggregated statistics |
| `/api/investigation/<category>` | Investigation records |
| `/api/investigation/sessions/<session_id>` | Individual session details |
| `/api/investigation/sources/<source_ip>` | Individual source details |

The backend uses HTTP status codes to distinguish successful requests, invalid input, missing records and internal data-loading failures.

## 9. Dashboard Frontend

The frontend was developed using HTML, CSS and JavaScript.

The dashboard uses an Apple-inspired visual design with a dark interface, consistent spacing, clear typography and responsive layouts.

The design focuses on presenting security information without unnecessary visual complexity.

![ARGUS Dashboard](../screenshots/04-dashboard/argus-final-live-data-integration.png)

### 9.1 Investigation Interface

The investigation interface supports eight record categories:

- Connections
- Authentications
- Alerts
- Sources
- Sessions
- Events
- Errors
- Closures

JavaScript retrieves investigation records from the Flask API and displays them within the dashboard.

### 9.2 Search and Filtering

Search functionality allows users to locate relevant records within the returned dataset.

Alert filtering supports severity and detection rule selection.

Multiple filters can be applied together.

### 9.3 Context-Aware Navigation

Investigation views support navigation between related records.

For example, an analyst can inspect an alert, investigate its source IP address, inspect an associated session and return to the previous investigation context.

This reduces the need to repeatedly locate the same records.

### 9.4 Frontend Safety

Dynamic record values are inserted using safe DOM text operations rather than treating untrusted values as HTML.

This reduces the risk of executing malicious markup contained in recorded usernames or other event fields.

Request cancellation is used in investigation workflows to reduce problems caused by outdated asynchronous responses.

## 10. Security Investigation Methodology

### 10.1 Alert Investigation

Alert investigation provides information about the triggered detection rule, severity, source IP address and associated activity.

![Alert Investigation](../screenshots/05-investigation/argus-final-live-alert-inspection.png)

### 10.2 Evidence Correlation

Related events are identified using the source IP address, event type and detection time window.

This helps explain the activity associated with a generated alert.

However, the alerts do not store explicit identifiers for every contributing event. Evidence correlation is therefore reconstructed from the available records.

### 10.3 Session Investigation

Session investigation groups events using their unique session identifiers.

An individual session can contain connection, authentication, error and closure events.

This allows the recorded connection lifecycle to be examined.

![Session Investigation](../screenshots/05-investigation/argus-final-live-session-inspection.png)

### 10.4 Source IP Investigation

Source investigation combines recorded events, sessions and alerts associated with an individual IP address.

This provides a broader understanding of the activity originating from that source.

![Source Investigation](../screenshots/05-investigation/argus-final-source-investigation-overview.png)

## 11. Security Controls

### 11.1 Network Isolation

The VMware host-only network was used to keep testing activity within the virtual lab.

UFW firewall rules restricted access to the management SSH service and honeypot.

The dashboard was not directly exposed to the Kali Linux testing machine.

### 11.2 File Permissions

| Resource | Permission |
|---|---|
| SSH key directory | 700 |
| Private SSH host key | 600 |
| Log directory | 700 |
| Event log | 600 |
| Alert log | 600 |

These permissions restrict access to sensitive runtime files.

### 11.3 Dependency Management

Python dependencies are recorded in `requirements.txt`.

Dependency vulnerability assessment and remediation were performed during development.

A subsequent vulnerability scan reported no known vulnerabilities at the time of testing.

### 11.4 Version Control Security

The Git ignore configuration excludes sensitive and unnecessary runtime resources, including:

- Private SSH keys
- Event and alert logs
- Python virtual environments
- Environment files
- Temporary files
- Python cache files
- Local configuration files

This reduces the risk of accidentally publishing sensitive runtime data.

## 12. Technical Limitations

The current implementation has several limitations:

- Detection requires manual execution of the detection engine.
- The complete dataset is processed during each detection run.
- Local JSONL storage is not designed for large-scale event ingestion.
- Log rotation and retention policies are not implemented.
- Detection thresholds are static.
- Distributed activity across multiple source IP addresses is not correlated.
- Resource capacity rejections are reported in the console rather than structured event logs.
- Alert evidence is reconstructed rather than linked through explicit event identifiers.
- The dashboard does not implement application-level authentication.
- The honeypot does not support interactive shell emulation.
- Testing was performed in an isolated lab rather than a production environment.
- A completely fresh installation has not been independently tested.

These limitations provide opportunities for further development.

## 13. Future Technical Improvements

Future versions could introduce continuous event processing, database-backed storage, configurable detection rules, automated alert notifications and additional authentication monitoring.

Integration with a SIEM platform could also allow ARGUS events to be correlated with other security data.

Additional improvements could include log rotation, dashboard authentication, stronger event correlation and larger-scale performance testing.

## 14. Conclusion

Developing ARGUS helped me understand the relationship between network communication, security event collection, detection engineering and incident investigation.

Building the individual components allowed me to explore how security monitoring systems work internally.

The project also demonstrated the importance of validating collected data, managing network resources, protecting sensitive files and testing security controls.

ARGUS is a functional educational SSH honeypot and threat detection system developed and tested within an authorized virtual lab.

Detailed testing results are available in the [Validation Report](validation-report.md).

Additional project information is available in the [README](../README.md).