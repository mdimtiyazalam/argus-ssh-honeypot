import json
from pathlib import Path
from datetime import datetime
from collections import defaultdict, deque
import tempfile
import ipaddress
import sys
from detection.rules import RULES

BASE_DIR = Path(__file__).resolve().parent.parent

EVENTS_FILE = BASE_DIR / "logs" / "events.jsonl"
ALERTS_FILE = BASE_DIR / "logs" / "alerts.jsonl"
def load_events(input_path=EVENTS_FILE):
    events = []

    if not input_path.exists():
        raise FileNotFoundError(
            f"Event log file not found: {input_path}"
        )

    with input_path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                event = json.loads(line)

            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON at line {line_number}: {error.msg}"
                ) from error

            if not isinstance(event, dict):
                raise ValueError(
                    f"Invalid event at line {line_number}: "
                    "Expected a JSON object"
                )


            required_fields = [
                "timestamp",
                "event_type",
                "source_ip"
            ]

            for field in required_fields:
                if field not in event:
                    raise ValueError(
                        f"Invalid event at line {line_number}: "
                        f"Missing required field '{field}'"
                    )

                if not isinstance(event[field], str):
                    raise ValueError(
                        f"Invalid event at line {line_number}: "
                        f"Field '{field}' must be a string"
                    )

            allowed_event_types = {
                "connection_received",
                "authentication_failed",
                "connection_closed",
                "connection_error"
            }

            if event["event_type"] not in allowed_event_types:
                raise ValueError(
                    f"Invalid event at line {line_number}: "
                    "Unknown event type"
                )

            if event["event_type"] == "authentication_failed":
                if "username" not in event:
                    raise ValueError(
                        f"Invalid event at line {line_number}: "
                        "Missing required field 'username'"
                    )

                if not isinstance(event["username"], str):
                    raise ValueError(
                        f"Invalid event at line {line_number}: "
                        "Field 'username' must be a string"
                    )
            try:
                ipaddress.ip_address(event["source_ip"])

            except ValueError as error:
                raise ValueError(
                    f"Invalid event at line {line_number}: "
                    "Invalid source IP address"
                ) from error

            try:
                event["timestamp"] = datetime.fromisoformat(
                    event["timestamp"]
                )

            except ValueError as error:
                raise ValueError(
                    f"Invalid event at line {line_number}: "
                    "Invalid timestamp format"
                ) from error

            if event["timestamp"].tzinfo is None:
                raise ValueError(
                    f"Invalid event at line {line_number}: "
                    "Timestamp must contain timezone information"
                )

            events.append(event)

    events.sort(key=lambda event: event["timestamp"])

    return events

def remove_expired_events(event_queue, current_time, window):
    while event_queue:
        oldest_time = event_queue[0]["timestamp"]

        elapsed_time = (
            current_time - oldest_time
        ).total_seconds()

        if elapsed_time > window:
            event_queue.popleft()
        else:
            break
def detect_repeated_failures(events):
    rule = RULES["SSH-001"]

    threshold = rule["threshold"]
    window = rule["window"]

    failure_queues = defaultdict(deque)

    alerts = []

    for event in events:
        if event["event_type"] != "authentication_failed":
            continue

        source_ip = event["source_ip"]
        current_time = event["timestamp"]

        queue = failure_queues[source_ip]

        remove_expired_events(queue, current_time, window)

        queue.append(event)
        if len(queue) == threshold:
            alert = {
                "timestamp": current_time.isoformat(),
                "rule_id": "SSH-001",
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "source_ip": source_ip,
                "event_count": len(queue),
                "window_seconds": window
            }

            alerts.append(alert)

    return alerts

def detect_multiple_usernames(events):
    rule = RULES["SSH-002"]

    threshold = rule["threshold"]
    window = rule["window"]

    username_queues = defaultdict(deque)

    alerts = []

    for event in events:
        if event["event_type"] != "authentication_failed":
            continue

        source_ip = event["source_ip"]
        current_time = event["timestamp"]

        queue = username_queues[source_ip]

        remove_expired_events(queue, current_time, window)

        previous_usernames = {
            item["username"] for item in queue
        }

        previous_count = len(previous_usernames)

        queue.append(event)
        unique_usernames = {
            item["username"] for item in queue
        }

        unique_count = len(unique_usernames)
        if previous_count < threshold <= unique_count:
            alert = {
                "timestamp": current_time.isoformat(),
                "rule_id": "SSH-002",
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "source_ip": source_ip,
                "event_count": len(queue),
                "unique_username_count": unique_count,
                "usernames": sorted(unique_usernames),
                "window_seconds": window
            }

            alerts.append(alert)

    return alerts

def detect_rapid_connections(events):
    rule = RULES["SSH-003"]
    threshold = rule["threshold"]
    window = rule["window"]

    connection_queues = defaultdict(deque)
    alerts = []

    for event in events:
        if event["event_type"] != "connection_received":
            continue

        source_ip = event["source_ip"]
        current_time = event["timestamp"]

        queue = connection_queues[source_ip]

        remove_expired_events(queue, current_time, window)

        queue.append(event)
        if len(queue) == threshold:
            alert = {
                "timestamp": current_time.isoformat(),
                "rule_id": "SSH-003",
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "source_ip": source_ip,
                "event_count": len(queue),
                "window_seconds": window
            }

            alerts.append(alert)

    return alerts

def run_detection(events):
    alerts = []

    alerts.extend(detect_repeated_failures(events))
    alerts.extend(detect_multiple_usernames(events))
    alerts.extend(detect_rapid_connections(events))

    alerts.sort(
        key=lambda alert: datetime.fromisoformat(alert["timestamp"])
    )

    return alerts

def save_alerts(alerts, output_path=ALERTS_FILE):
    output_path.parent.mkdir(parents=True, exist_ok=True)

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=output_path.parent,
            prefix="alerts_",
            suffix=".tmp",
            delete=False
        ) as temp_file:

            temp_path = Path(temp_file.name)

            for alert in alerts:
                temp_file.write(json.dumps(alert) + "\n")

        temp_path.replace(output_path)

    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)

def main(input_path=EVENTS_FILE, output_path=ALERTS_FILE):
    print("SSH Honeypot Detection Engine")
    print("Loading event records...")

    try:
        events = load_events(input_path)

    except (OSError, ValueError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1

    print("Total events loaded:", len(events))

    print("Running detection rules...")

    alerts = run_detection(events)

    print("Total alerts generated:", len(alerts))

    print("Saving alerts...")

    try:
        save_alerts(alerts, output_path)

    except (OSError, TypeError, ValueError) as error:
        print(f"[ERROR] Failed to save alerts: {error}", file=sys.stderr)
        return 1

    print("Alerts saved to:", output_path)

    return 0

if __name__ == "__main__":
    sys.exit(main())