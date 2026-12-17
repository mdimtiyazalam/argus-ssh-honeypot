from datetime import datetime, timezone, timedelta

from detection.detection_engine import detect_multiple_usernames

base_time = datetime.now(timezone.utc)
def create_event(
    seconds,
    username="root",
    source_ip="192.168.195.131",
    event_type="authentication_failed"
):
    return {
        "timestamp": base_time + timedelta(seconds=seconds),
        "source_ip": source_ip,
        "event_type": event_type,
        "username": username
    }
events = [
    create_event(seconds, username="root")
    for seconds in range(0, 50, 5)
]

alerts = detect_multiple_usernames(events)

assert len(alerts) == 0, "Repeated username triggered an alert"

print("[PASS] Repeated username test")
events = [
    create_event(0, username="root"),
    create_event(10, username="admin"),
    create_event(20, username="root"),
    create_event(30, username="admin")
]

alerts = detect_multiple_usernames(events)

assert len(alerts) == 0, "Alert generated below username threshold"

print("[PASS] Below-username-threshold test")
events = [
    create_event(0, username="root"),
    create_event(10, username="admin"),
    create_event(20, username="testuser")
]

alerts = detect_multiple_usernames(events)

assert len(alerts) == 1, "Expected exactly one alert"

assert alerts[0]["rule_id"] == "SSH-002", "Incorrect rule ID"

assert alerts[0]["unique_username_count"] == 3, "Incorrect username count"

assert alerts[0]["usernames"] == [
    "admin", "root", "testuser"
], "Incorrect usernames"

print("[PASS] Exact-username-threshold test")
events = [
    create_event(0, username="root"),
    create_event(5, username="admin"),
    create_event(10, username="testuser"),
    create_event(15, username="root"),
    create_event(20, username="admin"),
    create_event(25, username="testuser"),
    create_event(30, username="guest")
]

alerts = detect_multiple_usernames(events)

assert len(alerts) == 1, "Duplicate username alerts generated"

print("[PASS] Username alert suppression test")
events = [
    create_event(0, username="root"),
    create_event(40, username="admin"),
    create_event(75, username="testuser")
]

alerts = detect_multiple_usernames(events)

assert len(alerts) == 0, "Expired username triggered an alert"

print("[PASS] Username expiration test")
events = [
    create_event(0, username="root"),
    create_event(30, username="root"),
    create_event(40, username="admin"),
    create_event(75, username="testuser")
]

alerts = detect_multiple_usernames(events)

assert len(alerts) == 1, "Valid repeated username was lost"

assert alerts[0]["unique_username_count"] == 3, "Incorrect unique count"

print("[PASS] Repeated username expiration test")
events = [
    create_event(0, username="root", source_ip="192.168.195.131"),
    create_event(10, username="admin", source_ip="192.168.195.132"),
    create_event(20, username="testuser", source_ip="192.168.195.131")
]

alerts = detect_multiple_usernames(events)

assert len(alerts) == 0, "Usernames from different IPs were combined"
print("[PASS] Username source IP isolation test")
events = [
    create_event(0, username="root"),
    create_event(10, username="admin"),
    create_event(
        20,
        username="testuser",
        event_type="connection_received"
    )
]

events[2].pop("username")

alerts = detect_multiple_usernames(events)

assert len(alerts) == 0, "Unrelated event triggered an alert"

print("[PASS] Unrelated event filtering test")
events = [
    create_event(0, username="root"),
    create_event(10, username="admin"),
    create_event(20, username="testuser"),

    create_event(120, username="root"),
    create_event(130, username="admin"),
    create_event(140, username="testuser")
]

alerts = detect_multiple_usernames(events)

assert len(alerts) == 2, "Username detection did not reactivate correctly"

print("[PASS] Username alert reactivation test")
events = []

alerts = detect_multiple_usernames(events)

assert len(alerts) == 0, "Empty events triggered an alert"

print("[PASS] Empty username events test")