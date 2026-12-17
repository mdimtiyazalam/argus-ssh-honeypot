from datetime import datetime, timezone, timedelta
from collections import deque

from detection.detection_engine import remove_expired_events
current_time = datetime.now(timezone.utc)
window = 60
event_queue = deque([
    {
        "event_id": "A",
        "timestamp": current_time - timedelta(seconds=75)
    },
    {
        "event_id": "B",
        "timestamp": current_time - timedelta(seconds=60)
    },
    {
        "event_id": "C",
        "timestamp": current_time - timedelta(seconds=30)
    }
])
print("Before removing expired events:", len(event_queue))

remove_expired_events(event_queue, current_time, window)

print("After removing expired events:", len(event_queue))

for event in event_queue:
    print("Remaining event:", event["event_id"])

assert len(event_queue) == 2, "Incorrect event count"

assert event_queue[0]["event_id"] == "B", "Boundary event removed"

assert event_queue[1]["event_id"] == "C", "Valid event removed"

print("\n[PASS] Rolling window boundary test")
empty_queue = deque()

remove_expired_events(empty_queue, current_time, window)

assert len(empty_queue) == 0, "Empty queue test failed"

print("[PASS] Empty queue test")
expired_queue = deque([
    {
        "timestamp": current_time - timedelta(seconds=120)
    },
    {
        "timestamp": current_time - timedelta(seconds=90)
    },
    {
        "timestamp": current_time - timedelta(seconds=61)
    }
])

remove_expired_events(expired_queue, current_time, window)

assert len(expired_queue) == 0, "Expired events were retained"

print("[PASS] All expired events test")
valid_queue = deque([
    {
        "timestamp": current_time - timedelta(seconds=50)
    },
    {
        "timestamp": current_time - timedelta(seconds=30)
    },
    {
        "timestamp": current_time - timedelta(seconds=10)
    }
])

remove_expired_events(valid_queue, current_time, window)

assert len(valid_queue) == 3, "Valid events were removed"

print("[PASS] All valid events test")