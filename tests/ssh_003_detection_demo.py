from datetime import datetime, timezone, timedelta

from detection.detection_engine import detect_rapid_connections

base_time = datetime.now(timezone.utc)
def create_event(
    seconds,
    source_ip="192.168.195.131",
    event_type="connection_received"
):
    return {
        "timestamp": base_time + timedelta(seconds=seconds),
        "source_ip": source_ip,
        "event_type": event_type
    }
events = [
    create_event(0),
    create_event(10),
    create_event(20),
    create_event(30)
]

alerts = detect_rapid_connections(events)

assert len(alerts) == 0, "Below-threshold connections triggered an alert"

print("[PASS] Below-connection-threshold test")
events = [
    create_event(0),
    create_event(10),
    create_event(20),
    create_event(30),
    create_event(40)
]

alerts = detect_rapid_connections(events)

assert len(alerts) == 1, "Expected one connection alert"

assert alerts[0]["rule_id"] == "SSH-003", "Incorrect rule ID"

assert alerts[0]["event_count"] == 5, "Incorrect connection count"

assert alerts[0]["source_ip"] == "192.168.195.131", "Incorrect source IP"

print("[PASS] Exact-connection-threshold test")

events = [
    create_event(seconds)
    for seconds in range(0, 50, 5)
]

alerts = detect_rapid_connections(events)

assert len(alerts) == 1, "Duplicate connection alerts generated"

print("[PASS] Connection alert suppression test")
events = [
    create_event(0),
    create_event(20),
    create_event(40),
    create_event(60),
    create_event(80)
]

alerts = detect_rapid_connections(events)

assert len(alerts) == 0, "Expired connections triggered an alert"

print("[PASS] Connection expiration test")
events = [
    create_event(0),
    create_event(15),
    create_event(30),
    create_event(45),
    create_event(60)
]

alerts = detect_rapid_connections(events)

assert len(alerts) == 1, "Window boundary detection failed"

assert alerts[0]["event_count"] == 5, "Incorrect boundary connection count"

print("[PASS] Connection window boundary test")
events = [
    create_event(0, source_ip="192.168.195.131"),
    create_event(10, source_ip="192.168.195.132"),
    create_event(20, source_ip="192.168.195.131"),
    create_event(30, source_ip="192.168.195.132"),
    create_event(40, source_ip="192.168.195.131")
]

alerts = detect_rapid_connections(events)

assert len(alerts) == 0, "Connections from different IPs were combined"

print("[PASS] Connection source IP isolation test")
events = [
    create_event(0),
    create_event(10),
    create_event(20),
    create_event(30),
    create_event(40, event_type="authentication_failed"),
    create_event(45, event_type="connection_closed")
]

alerts = detect_rapid_connections(events)

assert len(alerts) == 0, "Unrelated events triggered a connection alert"

print("[PASS] Connection event filtering test")
events = []

alerts = detect_rapid_connections(events)

assert len(alerts) == 0, "Empty connection events triggered an alert"

print("[PASS] Empty connection events test")
events = [
    create_event(0),
    create_event(10),
    create_event(20),
    create_event(30),
    create_event(40),

    create_event(120),
    create_event(130),
    create_event(140),
    create_event(150),
    create_event(160)
]

alerts = detect_rapid_connections(events)

assert len(alerts) == 2, "Connection detection did not reactivate correctly"

print("[PASS] Connection alert reactivation test")