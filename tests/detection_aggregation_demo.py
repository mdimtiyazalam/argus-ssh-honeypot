from datetime import datetime, timezone, timedelta

from detection.detection_engine import run_detection

base_time = datetime.now(timezone.utc)
def create_event(
    seconds,
    event_type="authentication_failed",
    username="root",
    source_ip="192.168.195.131"
):
    event = {
        "timestamp": base_time + timedelta(seconds=seconds),
        "event_type": event_type,
        "source_ip": source_ip
    }

    if event_type == "authentication_failed":
        event["username"] = username

    return event

events = [
    create_event(0, event_type="connection_received"),
    create_event(5, username="root"),

    create_event(10, event_type="connection_received"),
    create_event(15, username="admin"),

    create_event(20, event_type="connection_received"),
    create_event(25, username="testuser"),

    create_event(30, event_type="connection_received"),
    create_event(35, username="root"),

    create_event(40, event_type="connection_received"),
    create_event(45, username="admin")
]

alerts = run_detection(events)
print("Total alerts:", len(alerts))

for alert in alerts:
    print(
        alert["rule_id"],
        alert["timestamp"],
        alert["severity"]
    )

assert len(alerts) == 3, "Incorrect total alert count"

print("[PASS] Combined alert count test")

rule_ids = [alert["rule_id"] for alert in alerts]

assert rule_ids == [
    "SSH-002",
    "SSH-003",
    "SSH-001"
], "Incorrect alert ordering"

print("[PASS] Detection rule ordering test")
timestamps = [
    datetime.fromisoformat(alert["timestamp"])
    for alert in alerts
]

assert timestamps == sorted(timestamps), "Alerts are not chronologically sorted"

print("[PASS] Chronological timestamp test")
events = []

alerts = run_detection(events)

assert len(alerts) == 0, "Empty events triggered alerts"

print("[PASS] Empty aggregation events test")

events = [
    create_event(0, event_type="connection_received"),
    create_event(5, username="root"),

    create_event(10, event_type="connection_received"),
    create_event(15, username="admin"),

    create_event(20, event_type="connection_received"),
    create_event(25, username="root"),

    create_event(30, event_type="connection_received"),
    create_event(35, username="admin")
]

alerts = run_detection(events)

assert len(alerts) == 0, "Below-threshold events triggered alerts"

print("[PASS] Below-all-thresholds test")