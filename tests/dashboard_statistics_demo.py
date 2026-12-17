from datetime import datetime, timezone, timedelta

from dashboard.data_loader import calculate_statistics

base_time = datetime(
    2026, 12, 13, 10, 0, 0,
    tzinfo=timezone.utc
)

def create_event(
    seconds,
    event_type="connection_received",
    source_ip="192.168.195.131",
    username="root"
):
    event = {
        "timestamp": base_time + timedelta(seconds=seconds),
        "event_type": event_type,
        "source_ip": source_ip
    }

    if event_type == "authentication_failed":
        event["username"] = username

    return event

def create_alert(
    seconds,
    rule_id="SSH-001",
    severity="HIGH"
):
    return {
        "timestamp": (
            base_time + timedelta(seconds=seconds)
        ).isoformat(),
        "rule_id": rule_id,
        "severity": severity
    }

events = [
        create_event(0, "connection_received"),
        create_event(5, "authentication_failed"),
        create_event(10, "authentication_failed"),
        create_event(15, "connection_closed"),
        create_event(20, "connection_received"),
        create_event(25, "connection_error"),
        create_event(30, "connection_closed")
]

alerts = [
    create_alert(10)
]

stats = calculate_statistics(events, alerts)

assert stats["total_events"] == 7
assert stats["total_connections"] == 2
assert stats["failed_authentications"] == 2
assert stats["connection_errors"] == 1
assert stats["closed_connections"] == 2
assert stats["total_alerts"] == 1
assert stats["unique_source_ips"] == 1

print("[PASS] Primary dashboard metrics")

alerts = [
    create_alert(10, "SSH-001", "HIGH"),
    create_alert(20, "SSH-002", "MEDIUM"),
    create_alert(30, "SSH-002", "MEDIUM"),
    create_alert(40, "SSH-003", "MEDIUM")
]

stats = calculate_statistics([], alerts)

assert stats["severity_distribution"] == {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 3,
    "LOW": 0
}

print("[PASS] Severity distribution")

assert stats["rule_distribution"] == {
    "SSH-001": 1,
    "SSH-002": 2,
    "SSH-003": 1
}

print("[PASS] Rule distribution")

events = [
    create_event(0, source_ip="192.168.195.131"),
    create_event(5, source_ip="192.168.195.131"),
    create_event(10, source_ip="192.168.195.132"),
    create_event(15, source_ip="192.168.195.131"),
    create_event(20, source_ip="192.168.195.132"),
    create_event(
        25,
        "authentication_failed",
        source_ip="192.168.195.131"
    )
]

stats = calculate_statistics(events, [])

assert stats["unique_source_ips"] == 2
assert stats["total_connections"] == 5

assert stats["top_source_ips"] == [
    ("192.168.195.131", 3),
    ("192.168.195.132", 2)
]

print("[PASS] Source IP statistics")

events = [
    create_event(0, "authentication_failed", username="root"),
    create_event(5, "authentication_failed", username="admin"),
    create_event(10, "authentication_failed", username="root"),
    create_event(15, "authentication_failed", username="testuser"),
    create_event(20, "authentication_failed", username="root"),
    create_event(25, "authentication_failed", username="admin"),
    create_event(30, "connection_received")
]

stats = calculate_statistics(events, [])

assert stats["top_usernames"] == [
    ("root", 3),
    ("admin", 2),
    ("testuser", 1)
]

assert stats["failed_authentications"] == 6

print("[PASS] Username statistics")

events = [
    create_event(0, "connection_received"),
    create_event(30, "authentication_failed"),
    create_event(7200, "connection_received"),
    create_event(7230, "authentication_failed")
]

alerts = [
    create_alert(7240)
]

stats = calculate_statistics(events, alerts)

timeline = stats["activity_timeline"]

assert len(timeline) == 3

assert timeline[0] == {
    "hour": "2026-12-13 10:00",
    "connections": 1,
    "failed_authentications": 1,
    "alerts": 0
}

assert timeline[1] == {
    "hour": "2026-12-13 11:00",
    "connections": 0,
    "failed_authentications": 0,
    "alerts": 0
}

assert timeline[2] == {
    "hour": "2026-12-13 12:00",
    "connections": 1,
    "failed_authentications": 1,
    "alerts": 1
}

print("[PASS] Hourly activity and missing intervals")

events = [
    create_event(0, "connection_received"),
    create_event(30, "authentication_failed")
]

ist = timezone(timedelta(hours=5, minutes=30))

events[1]["timestamp"] = events[1]["timestamp"].astimezone(ist)

alerts = [
    create_alert(40)
]

alerts[0]["timestamp"] = (
    datetime.fromisoformat(alerts[0]["timestamp"])
    .astimezone(ist)
    .isoformat()
)

stats = calculate_statistics(events, alerts)

assert len(stats["activity_timeline"]) == 1

assert stats["activity_timeline"][0] == {
    "hour": "2026-12-13 10:00",
    "connections": 1,
    "failed_authentications": 1,
    "alerts": 1
}

print("[PASS] Timezone conversion")

alerts = [
    create_alert(seconds)
    for seconds in range(0, 150, 10)
]

stats = calculate_statistics([], alerts)

recent_alerts = stats["recent_alerts"]

assert stats["total_alerts"] == 15
assert len(recent_alerts) == 10

assert recent_alerts[0] == create_alert(140)
assert recent_alerts[-1] == create_alert(50)

assert recent_alerts == [
    create_alert(seconds)
    for seconds in range(140, 40, -10)
]

print("[PASS] Recent alert ordering and limit")

stats = calculate_statistics([], [])

assert stats["total_events"] == 0
assert stats["total_connections"] == 0
assert stats["failed_authentications"] == 0
assert stats["connection_errors"] == 0
assert stats["closed_connections"] == 0
assert stats["total_alerts"] == 0
assert stats["unique_source_ips"] == 0

assert stats["top_source_ips"] == []
assert stats["top_usernames"] == []
assert stats["activity_timeline"] == []
assert stats["recent_alerts"] == []

assert all(
    count == 0
    for count in stats["severity_distribution"].values()
)

assert all(
    count == 0
    for count in stats["rule_distribution"].values()
)

print("[PASS] Empty dataset handling")