from datetime import datetime, timezone, timedelta

from detection.detection_engine import detect_repeated_failures

base_time = datetime.now(timezone.utc)
def create_event(
    seconds,
    source_ip="192.168.195.131",
    event_type="authentication_failed"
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

alerts = detect_repeated_failures(events)

assert len(alerts) == 0, "Alert generated below threshold"

print("[PASS] Below-threshold test")
events = [
    create_event(0),
    create_event(10),
    create_event(20),
    create_event(30),
    create_event(40)
]

alerts = detect_repeated_failures(events)

assert len(alerts) == 1, "Expected exactly one alert"

assert alerts[0]["rule_id"] == "SSH-001", "Incorrect rule ID"

assert alerts[0]["event_count"] == 5, "Incorrect event count"

assert alerts[0]["source_ip"] == "192.168.195.131", "Incorrect source IP"

print("[PASS] Exact-threshold test")
events = [
    create_event(seconds)
    for seconds in range(0, 50, 5)
]

alerts = detect_repeated_failures(events)

assert len(alerts) == 1, "Duplicate alerts generated"

print("[PASS] Alert suppression test")

events = [
    create_event(0),
    create_event(20),
    create_event(40),
    create_event(60),
    create_event(80)
]

alerts = detect_repeated_failures(events)

assert len(alerts) == 0, "Alert generated outside time window"

print("[PASS] Time window expiration test")
events = [
    create_event(0, source_ip="192.168.195.131"),
    create_event(10, source_ip="192.168.195.132"),
    create_event(20, source_ip="192.168.195.131"),
    create_event(30, source_ip="192.168.195.132"),
    create_event(40, source_ip="192.168.195.131")
]

alerts = detect_repeated_failures(events)

assert len(alerts) == 0, "Failures from different IPs were combined"

print("[PASS] Source IP isolation test")
events = [
    create_event(0),
    create_event(5, event_type="connection_received"),
    create_event(10),
    create_event(15, event_type="connection_closed"),
    create_event(20),
    create_event(25),
    create_event(30, event_type="connection_received")
]

alerts = detect_repeated_failures(events)

assert len(alerts) == 0, "Unrelated events triggered an alert"

print("[PASS] Unrelated events test")
events = []

alerts = detect_repeated_failures(events)

assert len(alerts) == 0, "Empty event list test failed"

print("[PASS] Empty event list test")
events = [
    create_event(seconds)
    for seconds in range(0, 50, 10)
]

events.extend([
    create_event(seconds)
    for seconds in range(120, 170, 10)
])

alerts = detect_repeated_failures(events)

assert len(alerts) == 2, "Alert reactivation failed"

print("[PASS] Alert reactivation test")