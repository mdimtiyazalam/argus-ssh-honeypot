# ARGUS — SSH Honeypot Threat Detection

ARGUS is a Python-based SSH honeypot and threat detection project that I developed to understand how suspicious SSH activity can be captured, analyzed, detected and investigated in an isolated cybersecurity lab.

The project combines a custom SSH honeypot, structured event logging, a rule-based detection engine and an interactive investigation dashboard. Instead of relying entirely on existing honeypot platforms, I built the main components myself to understand how the underlying technologies work.

All testing was performed in a controlled virtual lab using Ubuntu Server and Kali Linux.

## Dashboard Preview

![ARGUS Dashboard](screenshots/04-dashboard/argus-final-live-data-integration.png)

## Project Objectives

- Understand how SSH connections and authentication requests work.
- Build a custom SSH honeypot using Python and Paramiko.
- Capture and store security events in a structured format.
- Detect suspicious SSH activity using custom detection rules.
- Develop an interactive dashboard for security monitoring and investigation.
- Implement network isolation and resource protection mechanisms.
- Validate the complete workflow from event collection to alert investigation.

## Key Features

### SSH Honeypot

- Custom SSH server built using Python sockets and Paramiko.
- Multithreaded connection handling.
- RSA 3072-bit SSH host key.
- Password authentication monitoring.
- Automatic rejection of authentication attempts.
- Unique session identifiers for connection tracking.
- Connection error and session closure monitoring.
- Passwords are not stored in the event logs.

### Structured Event Logging

Security events are stored in JSON Lines (JSONL) format.

Each event contains a UTC timestamp, event type, session identifier and relevant connection information.

The honeypot records four event types:

| Event Type | Description |
|---|---|
| `connection_received` | A new SSH connection was received |
| `authentication_failed` | An SSH authentication attempt was rejected |
| `connection_error` | An error occurred during connection handling |
| `connection_closed` | The connection was closed |

![Structured Event Logging](screenshots/02-honeypot-logging/argus-final-live-event-logging.png)

### Threat Detection Engine

The detection engine processes recorded events and identifies suspicious activity using configurable detection rules.

Events are validated, sorted chronologically and grouped by source IP address. Rolling time windows are used to identify activity that reaches the configured detection thresholds.

| Rule ID | Detection | Threshold | Time Window | Severity |
|---|---|---|---|---|
| SSH-001 | Repeated SSH authentication failures | 5 failed attempts | 60 seconds | HIGH |
| SSH-002 | Multiple SSH username attempts | 3 distinct usernames | 60 seconds | MEDIUM |
| SSH-003 | Rapid SSH connection attempts | 5 connections | 60 seconds | MEDIUM |

The detection engine regenerates the alert dataset instead of repeatedly appending the same alerts. Alert files are written using temporary files and atomic replacement to reduce the risk of incomplete output.

### Investigation Dashboard

The ARGUS dashboard was developed using Flask, HTML, CSS and JavaScript.

It provides a centralized interface for monitoring recorded activity and investigating generated alerts.

Dashboard capabilities include:

- Security event statistics.
- SSH connection monitoring.
- Failed authentication analysis.
- Alert severity distribution.
- Detection rule distribution.
- Source IP analysis.
- Targeted username analysis.
- Activity timelines.
- Recent security alerts.
- Session investigation.
- Alert evidence inspection.
- Search and filtering.
- Context-aware investigation navigation.
- Responsive desktop and mobile layouts.

![Dashboard Overview](screenshots/04-dashboard/argus-dashboard-overview.png)

## System Architecture

![ARGUS System Architecture](diagrams/argus-architecture.svg)

The project follows a modular architecture.

1. Kali Linux generates controlled SSH activity inside the isolated lab.
2. The SSH honeypot receives connections and authentication requests.
3. The event logger records security events in `events.jsonl`.
4. The detection engine processes the recorded events.
5. Suspicious activity generates alerts in `alerts.jsonl`.
6. The Flask backend loads and validates events and alerts.
7. The ARGUS dashboard presents statistics and investigation records.

The detection engine is executed separately from the honeypot. It is not a continuous real-time detection service.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application development |
| Paramiko | SSH protocol implementation |
| Python Socket | TCP network communication |
| Threading | Concurrent connection handling |
| Flask | Dashboard backend and REST API |
| HTML | Dashboard structure |
| CSS | Dashboard styling and responsive design |
| JavaScript | Dashboard interactions and investigation |
| JSONL | Event and alert storage |
| Ubuntu Server | Honeypot hosting environment |
| Kali Linux | Controlled security testing |
| VMware | Virtual lab environment |
| UFW | Network access control |
| Git | Version control |
| VS Code | Development and remote administration |

## Lab Environment

The project was developed using two virtual machines connected through a VMware host-only network.

| Device | IP Address | Purpose |
|---|---|---|
| Windows Host | 192.168.195.1 | Administration and dashboard access |
| Ubuntu Server | 192.168.195.130 | Honeypot, detection engine and dashboard |
| Kali Linux | 192.168.195.131 | Controlled SSH security testing |

Network subnet: `192.168.195.0/24`

The host-only network was used to isolate the lab from external networks.

![Isolated Lab Network](screenshots/01-lab-environment/09-ubuntu-isolated-network-verification.png)

## Security Hardening

Security was considered throughout the development of ARGUS.

### Network Security

- Host-only virtual network isolation.
- UFW firewall with restricted incoming connections.
- Management SSH access restricted to the Windows host.
- Honeypot access restricted to the Kali Linux test machine.
- Dashboard bound to the local loopback interface.
- Dashboard access through SSH port forwarding.
- Direct dashboard access from the test machine blocked.

![Firewall Configuration](screenshots/06-security-hardening/argus-firewall-configuration.png)

### Resource Protection

The honeypot includes resource protection mechanisms to reduce the impact of excessive or incomplete connections.

| Configuration | Value |
|---|---|
| Maximum concurrent connections | 20 |
| TCP socket backlog | 10 |
| SSH negotiation timeout | 10 seconds |
| Post-negotiation session timeout | 30 seconds |

A bounded semaphore controls the number of active connection workers. Connections exceeding the configured capacity are rejected.

Socket and SSH transport resources are released during connection cleanup.

![Resource Protection](screenshots/06-security-hardening/argus-honeypot-resource-protection.png)

### Sensitive File Protection

| Resource | Linux Permissions |
|---|---|
| SSH key directory | 700 |
| Private SSH host key | 600 |
| Log directory | 700 |
| Event log | 600 |
| Alert log | 600 |

Private keys, runtime logs, virtual environments and temporary files are excluded from version control.

### Dependency Security

Python dependencies were reviewed for known vulnerabilities during development. Identified dependency vulnerabilities were addressed, followed by another vulnerability scan.

![Dependency Remediation](screenshots/01-lab-environment/34-vulnerability-remediation-comparison.png)

The post-remediation scan reported no known vulnerabilities at the time of testing. This does not guarantee that future vulnerabilities will not be discovered.

## Investigation Capabilities

### Alert Investigation

Individual alerts can be inspected to review the detection rule, severity, source IP, timestamp, detection threshold and associated activity.

![Alert Inspection](screenshots/05-investigation/argus-final-live-alert-inspection.png)

### Alert Evidence

Related event records can be reviewed to understand the activity associated with a generated alert.

Evidence correlation is based on recorded events, source IP addresses and detection time windows.

![Alert Evidence](screenshots/05-investigation/argus-final-live-alert-evidence.png)

### Session Investigation

Individual SSH sessions can be investigated using their unique session identifiers.

Session investigation provides information about:

- Source IP address and port.
- Connection timestamps.
- Authentication attempts.
- Connection errors.
- Session duration.
- Recorded session events.

![Session Investigation](screenshots/05-investigation/argus-final-live-session-inspection.png)

### Source IP Investigation

Source investigation provides a consolidated view of recorded activity associated with an individual IP address.

![Source Investigation](screenshots/05-investigation/argus-final-source-investigation-overview.png)

### Search and Filtering

Investigation records can be searched, and alerts can be filtered using severity and detection rules.

![Alert Filtering](screenshots/05-investigation/argus-alert-combined-filtering.png)

### Responsive Dashboard

The dashboard supports different screen sizes, including mobile displays.

![Mobile Dashboard](screenshots/04-dashboard/argus-responsive-mobile-overview.png)

## Installation and Setup

### Prerequisites

- Linux environment, preferably Ubuntu Server.
- Python 3.12.
- Python virtual environment support.
- OpenSSH client and `ssh-keygen`.
- Git.
- An isolated virtual network.
- A separate authorized testing machine.

Run the following commands from the root directory of the cloned repository.

### 1. Create a Python Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 2. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

Verify dependency consistency:

```bash
python -m pip check
```

### 3. Generate an SSH Host Key

The private SSH host key is not included in the repository.

Create the required directory:

```bash
mkdir -p config/keys
chmod 700 config/keys
```

Generate a new RSA host key:

```bash
ssh-keygen -t rsa -b 3072 \
    -f config/keys/ssh_host_rsa_key -N ""
```

Set the appropriate permissions:

```bash
chmod 600 config/keys/ssh_host_rsa_key
chmod 644 config/keys/ssh_host_rsa_key.pub
```

Do not overwrite an existing host key unless key replacement is intended.

### 4. Configure the Lab IP Address

Identify the IP address of the honeypot machine:

```bash
ip -br addr
```

Open `honeypot/ssh_server.py` and update the following configuration to match the isolated lab network:

```python
HOST = "192.168.195.130"
PORT = 2222
```

The IP address shown above belongs to my original lab environment.

Use the appropriate isolated network interface address for your own setup.

Configure the firewall to allow honeypot connections only from authorized testing machines. Keep management SSH access restricted to trusted administration devices.

### 5. Initialize Runtime Logs

```bash
python -c "import honeypot.event_logger"
chmod 700 logs
```

The event logger automatically creates the event log if it does not exist.

Initialize the alert dataset:

```bash
python -m detection.detection_engine
```

Both event and alert files must exist before starting the dashboard.

## Running ARGUS

### Start the SSH Honeypot

```bash
python -m honeypot.ssh_server
```

The honeypot listens on the configured lab IP address and TCP port 2222.

### Generate Controlled SSH Activity

From an authorized test machine inside the isolated network:

```bash
ssh -p 2222 testuser@192.168.195.130
```

Replace the IP address with the configured honeypot address.

Authentication attempts will be rejected and recorded by the honeypot.

Use only test usernames and dummy passwords.

### Run the Detection Engine

Open another terminal, activate the virtual environment and execute:

```bash
python -m detection.detection_engine
```

The detection engine reads the recorded events and generates alerts when the configured detection conditions are met.

Run the detection engine again after collecting additional events to update the alert dataset.

### Start the Dashboard

```bash
python -m dashboard.app
```

The dashboard runs at:

```text
http://127.0.0.1:5000
```

For remote administration, use VS Code port forwarding or an SSH tunnel.

Example from an authorized administration machine:

```bash
ssh -N -L 5000:127.0.0.1:5000 \
    <username>@<server-ip>
```

Open the forwarded local port in a browser.

The dashboard should not be directly exposed to an untrusted network.

## REST API

| Endpoint | Description |
|---|---|
| `/` | Main dashboard |
| `/api/statistics` | Aggregated security statistics |
| `/api/investigation/connections` | SSH connection records |
| `/api/investigation/authentications` | Authentication records |
| `/api/investigation/alerts` | Generated alerts |
| `/api/investigation/sources` | Source IP records |
| `/api/investigation/sessions` | SSH session records |
| `/api/investigation/events` | Recorded security events |
| `/api/investigation/errors` | Connection error records |
| `/api/investigation/closures` | Connection closure records |
| `/api/investigation/sessions/<session_id>` | Individual session details |
| `/api/investigation/sources/<source_ip>` | Individual source IP details |

The backend validates input and recorded data and returns appropriate error responses for invalid requests and data-loading failures.

## Testing and Validation

Testing was performed throughout development using Python validation scripts and controlled SSH activity from Kali Linux.

The testing process covered:

- TCP socket communication.
- Concurrent connection handling.
- Structured event logging.
- Session event sequence validation.
- Detection rule thresholds.
- Rolling time window behaviour.
- Alert storage and replacement.
- Detection pipeline integration.
- Dashboard statistics.
- Dashboard backend functionality.
- Investigation API functionality.
- Firewall access restrictions.
- SSH negotiation timeouts.
- Connection resource cleanup.
- Semaphore capacity and reuse.

### Selected Validation Results

| Validation | Result |
|---|---|
| Alert storage validation | 8/8 passed |
| Detection pipeline validation | 6/6 passed |
| Dashboard backend validation | 5/5 passed |
| Investigation API validation | 27/27 passed |
| Final session validation | 29/29 passed |
| Detection output reproducibility | Passed |
| Sensitive file permission verification | Passed |

![Investigation API Validation](screenshots/07-final-validation/argus-final-investigation-api-validation.png)

The final detection reproducibility check confirmed that processing the same 89 recorded events generated an identical alert file, verified using SHA-256.

The semaphore capacity was also verified through an in-process test. A full network-based test involving 21 simultaneous connections was not performed.

## Final Project Results

The following results were recorded during controlled testing in the isolated lab.

| Metric | Result |
|---|---:|
| Total security events | 89 |
| SSH connections | 29 |
| Failed authentication attempts | 25 |
| Closed connections | 29 |
| Connection errors | 6 |
| Unique source IP addresses | 1 |
| Generated alerts | 6 |
| Valid SSH sessions | 29/29 |

### Alert Severity Distribution

| Severity | Alerts |
|---|---:|
| Critical | 0 |
| High | 1 |
| Medium | 5 |
| Low | 0 |

### Detection Rule Distribution

| Detection Rule | Alerts |
|---|---:|
| SSH-001 | 1 |
| SSH-002 | 4 |
| SSH-003 | 1 |

### Targeted Usernames

| Username | Attempts |
|---|---:|
| root | 12 |
| testuser | 4 |
| admin | 3 |
| argus-test | 2 |
| argus-admin | 2 |
| argus-user | 2 |

All recorded activity was generated through authorized lab testing. These results do not represent attacks captured from the public internet.

Screenshots were captured at different stages of development, so some screenshots contain earlier event and alert counts.

## Repository Structure

```text
ssh-honeypot-threat-detection/
├── dashboard/
│   ├── static/
│   ├── templates/
│   │   └── index.html
│   ├── app.py
│   ├── data_loader.py
│   └── investigation.py
├── detection/
│   ├── detection_engine.py
│   └── rules.py
├── diagrams/
│   └── argus-architecture.svg
├── honeypot/
│   ├── event_logger.py
│   └── ssh_server.py
├── screenshots/
│   ├── 01-lab-environment/
│   ├── 02-honeypot-logging/
│   ├── 03-threat-detection/
│   ├── 04-dashboard/
│   ├── 05-investigation/
│   ├── 06-security-hardening/
│   └── 07-final-validation/
├── tests/
├── .gitignore
├── requirements.txt
└── README.md
```

Runtime directories such as `logs/`, `config/keys/` and `.venv/` are excluded from the repository.

## Project Evidence

The repository includes 29 selected screenshots documenting the development, testing and validation of ARGUS.

| Category | Evidence |
|---|---|
| Lab environment | [View screenshots](screenshots/01-lab-environment/) |
| Honeypot and logging | [View screenshots](screenshots/02-honeypot-logging/) |
| Threat detection | [View screenshots](screenshots/03-threat-detection/) |
| Dashboard | [View screenshots](screenshots/04-dashboard/) |
| Investigation | [View screenshots](screenshots/05-investigation/) |
| Security hardening | [View screenshots](screenshots/06-security-hardening/) |
| Final validation | [View screenshots](screenshots/07-final-validation/) |

## Current Limitations

- The honeypot monitors password authentication attempts but does not provide an interactive shell.
- Detection is performed through a manually executed batch process.
- Event and alert storage uses local JSONL files rather than a database.
- Detection rules are based on fixed thresholds.
- Alert evidence is correlated using source IP addresses and time windows rather than explicit event identifiers.
- Connections rejected because of resource capacity are reported in the console but are not stored as structured events.
- Log rotation and long-term retention management are not implemented.
- The dashboard does not include application-level authentication.
- Testing was limited to an isolated virtual lab.
- Installation instructions were reviewed against the implementation, but a completely fresh installation has not been independently tested.

ARGUS is an educational cybersecurity project and is not intended to replace a production-grade honeypot or SIEM platform.

## Future Improvements

Possible improvements include:

- Continuous event processing and automated detection.
- Configurable detection thresholds and server settings.
- Database-backed event and alert storage.
- Log rotation and retention policies.
- Dashboard authentication and access control.
- Integration with SIEM platforms such as Wazuh.
- Additional detection rules.
- Automated alert notifications.
- Threat intelligence enrichment.

## What I Learned

Building ARGUS helped me understand how different security monitoring components work together.

Instead of only using existing cybersecurity tools, I worked directly with network sockets, SSH protocol handling, multithreading, structured logging, detection logic, backend APIs and frontend development.

I also learned how important input validation, resource management, network isolation, secure file permissions and testing are when developing security-related applications.

The investigation dashboard helped me understand how raw security events can be converted into useful information for analyzing suspicious activity.

## Ethical Use

ARGUS was developed for educational purposes and authorized cybersecurity research.

All testing was performed inside an isolated virtual lab. This project should only be used on systems and networks where the necessary authorization has been obtained.

## Author

**Md Imtiyaz**

Cybersecurity Student

B.Tech Computer Science and Engineering — Cyber Security and Blockchain