import json
import ipaddress
from detection.rules import RULES
from pathlib import Path
from collections import Counter
from detection.detection_engine import load_events
from datetime import datetime, timezone, timedelta

BASE_DIR = Path(__file__).resolve().parent.parent

EVENTS_FILE = BASE_DIR / "logs" / "events.jsonl"
ALERTS_FILE = BASE_DIR / "logs" / "alerts.jsonl"

REQUIRED_ALERT_FIELDS = {
    "timestamp": str,
    "rule_id": str,
    "rule_name": str,
    "severity": str,
    "source_ip": str,
    "event_count": int,
    "window_seconds": int
}



def read_jsonl(file_path):
    if not file_path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    records = []

    with file_path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON in {file_path.name} at line {line_number}"
                ) from error

            if not isinstance(record, dict):
                raise ValueError(
                    f"Invalid record in {file_path.name} at line {line_number}: "
                    "Expected a JSON object"
                )

            records.append(record)

    return records

def load_dashboard_events():
    return load_events(EVENTS_FILE)


def load_dashboard_alerts():
    alerts = read_jsonl(ALERTS_FILE)

    for alert in alerts:
        validate_alert(alert)

    return alerts

def validate_alert(alert):
    for field, expected_type in REQUIRED_ALERT_FIELDS.items():

        if field not in alert:
            raise ValueError(f"Missing alert field: {field}")

        if type(alert[field]) is not expected_type:
            raise ValueError(f"Invalid data type for alert field: {field}")

    if alert["severity"] not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        raise ValueError("Invalid alert severity")

    if alert["event_count"] <= 0:
        raise ValueError("Event count must be positive")

    if alert["window_seconds"] <= 0:
        raise ValueError("Detection window must be positive")

    try:
        timestamp = datetime.fromisoformat(alert["timestamp"])
    except ValueError as error:
        raise ValueError("Invalid alert timestamp") from error

    if timestamp.utcoffset() is None:
        raise ValueError("Alert timestamp must include a timezone")

    try:
        ipaddress.ip_address(alert["source_ip"])
    except ValueError as error:
        raise ValueError("Invalid alert source IP address") from error

    if alert["rule_id"] not in RULES:
        raise ValueError("Unknown alert rule ID")

    if alert["rule_id"] == "SSH-002":
        if type(alert.get("unique_username_count")) is not int:
            raise ValueError("Invalid unique username count")

        if not isinstance(alert.get("usernames"), list):
            raise ValueError("Invalid usernames list")

        usernames = alert["usernames"]
        unique_count = alert["unique_username_count"]

        if not all(isinstance(username, str) for username in usernames):
            raise ValueError("Invalid username data type")

        if unique_count <= 0 or unique_count != len(set(usernames)):
            raise ValueError("Inconsistent unique username count")

        if len(usernames) != unique_count:
            raise ValueError("Duplicate usernames in alert")

        if unique_count > alert["event_count"]:
            raise ValueError("Username count exceeds event count")

def calculate_statistics(events, alerts):
    event_counts = Counter(
        event["event_type"] for event in events
    )

    unique_source_ips = {
        event["source_ip"] for event in events
    }

    severity_counts = Counter(
        alert["severity"] for alert in alerts
    )

    rule_counts = Counter(
        alert["rule_id"] for alert in alerts
    )

    source_ip_counts = Counter(
        event["source_ip"]
        for event in events
        if event["event_type"] == "connection_received"
    )

    username_counts = Counter(
        event["username"]
        for event in events
        if event["event_type"] == "authentication_failed"
    )

    hourly_connections = Counter(
        event["timestamp"].astimezone(timezone.utc).strftime("%Y-%m-%d %H:00")
        for event in events
        if event["event_type"] == "connection_received"
    )

    hourly_failures = Counter(
        event["timestamp"].astimezone(timezone.utc).strftime("%Y-%m-%d %H:00")
        for event in events
        if event["event_type"] == "authentication_failed"
    )

    hourly_alerts = Counter(
        datetime.fromisoformat(alert["timestamp"])
        .astimezone(timezone.utc)
        .strftime("%Y-%m-%d %H:00")
        for alert in alerts
    )

    all_hours = sorted(
        set(hourly_connections)
        | set(hourly_failures)
        | set(hourly_alerts)
    )

    timeline_hours = []

    if all_hours:
        current_hour = datetime.strptime(
            all_hours[0], "%Y-%m-%d %H:%M"
        )

        last_hour = datetime.strptime(
            all_hours[-1], "%Y-%m-%d %H:%M"
        )

        while current_hour <= last_hour:
            timeline_hours.append(
                current_hour.strftime("%Y-%m-%d %H:%M")
            )

            current_hour += timedelta(hours=1)

    activity_timeline = [
        {
            "hour": hour,
            "connections": hourly_connections[hour],
            "failed_authentications": hourly_failures[hour],
            "alerts": hourly_alerts[hour]
        }
        for hour in timeline_hours
    ]

    recent_alerts = sorted(
        alerts,
        key=lambda alert: datetime.fromisoformat(alert["timestamp"]),
        reverse=True
    )[:10]


    statistics = {
        "total_events": len(events),
        "total_connections": event_counts["connection_received"],
        "failed_authentications": event_counts["authentication_failed"],
        "connection_errors": event_counts["connection_error"],
        "closed_connections": event_counts["connection_closed"],
        "unique_source_ips": len(unique_source_ips),
        "severity_distribution": {
            severity: severity_counts[severity]
            for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        },
        "rule_distribution": {
            rule_id: rule_counts[rule_id]
            for rule_id in RULES
        },
        "top_source_ips": source_ip_counts.most_common(10),
        "top_usernames": username_counts.most_common(10),
        "activity_timeline": activity_timeline,
        "recent_alerts": recent_alerts,
        "total_alerts": len(alerts)
    }

    return statistics