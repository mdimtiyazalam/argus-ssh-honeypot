import json
import tempfile

from pathlib import Path
from datetime import datetime

from detection.detection_engine import load_events
valid_event = {
    "timestamp": "2026-12-12T12:00:00+00:00",
    "event_type": "authentication_failed",
    "source_ip": "192.168.195.131",
    "username": "root"
}
with tempfile.TemporaryDirectory() as temp_dir:
    test_path = Path(temp_dir) / "events.jsonl"

    test_path.write_text(
        json.dumps(valid_event) + "\n",
        encoding="utf-8"
    )
    events = load_events(test_path)

    print("Loaded events:", events)
    print("Total events:", len(events))
    print("Timestamp type:", type(events[0]["timestamp"]))

    assert len(events) == 1, "Incorrect event count"

    assert isinstance(events[0]["timestamp"], datetime), \
        "Timestamp was not converted"

    assert events[0]["source_ip"] == valid_event["source_ip"], \
        "Source IP does not match"

    assert events[0]["username"] == valid_event["username"], \
        "Username does not match"

    print("[PASS] Valid event loading test")

    test_path.write_text("", encoding="utf-8")

    events = load_events(test_path)

    assert events == [], "Empty file did not return an empty list"

    print("[PASS] Empty event file test")

    missing_path = Path(temp_dir) / "missing.jsonl"

    try:
        load_events(missing_path)

    except FileNotFoundError:
        print("[PASS] Missing event file test")

    else:
        raise AssertionError(
            "Expected FileNotFoundError was not raised"
        )
    test_path.write_text(
        json.dumps(valid_event) + "\n"
        + '{"username": "root"\n',
        encoding="utf-8"
    )

    try:
        load_events(test_path)

    except ValueError as error:
        assert "Invalid JSON at line 2" in str(error), \
            "Incorrect JSON error message"

        print("Expected error:", error)
        print("[PASS] Malformed JSON test")

    else:
        raise AssertionError(
            "Expected ValueError was not raised"
        )
    test_path.write_text(
        json.dumps(["root", "admin", "testuser"]) + "\n",
        encoding="utf-8"
    )

    try:
        load_events(test_path)

    except ValueError as error:
        assert "Expected a JSON object" in str(error), \
            "Incorrect event structure error message"

        print("Expected error:", error)
        print("[PASS] Invalid event structure test")

    else:
        raise AssertionError(
            "Expected ValueError was not raised"
        )

    invalid_event = valid_event.copy()
    invalid_event.pop("source_ip")

    test_path.write_text(
        json.dumps(invalid_event) + "\n",
        encoding="utf-8"
    )

    try:
        load_events(test_path)

    except ValueError as error:
        assert "Missing required field 'source_ip'" in str(error), \
            "Incorrect missing field error message"

        print("Expected error:", error)
        print("[PASS] Missing required field test")

    else:
        raise AssertionError(
            "Expected ValueError was not raised"
        )
    invalid_event = valid_event.copy()
    invalid_event["source_ip"] = 12345

    test_path.write_text(
        json.dumps(invalid_event) + "\n",
        encoding="utf-8"
    )

    try:
        load_events(test_path)

    except ValueError as error:
        assert "Field 'source_ip' must be a string" in str(error), \
            "Incorrect field type error message"

        print("Expected error:", error)
        print("[PASS] Invalid field data type test")

    else:
        raise AssertionError(
            "Expected ValueError was not raised"
        )
    invalid_event = valid_event.copy()
    invalid_event.pop("username")

    test_path.write_text(
        json.dumps(invalid_event) + "\n",
        encoding="utf-8"
    )

    try:
        load_events(test_path)

    except ValueError as error:
        assert "Missing required field 'username'" in str(error), \
            "Incorrect missing username error message"

        print("Expected error:", error)
        print("[PASS] Missing username test")

    else:
        raise AssertionError(
            "Expected ValueError was not raised"
        )
    invalid_event = valid_event.copy()
    invalid_event["username"] = None

    test_path.write_text(
        json.dumps(invalid_event) + "\n",
        encoding="utf-8"
    )

    try:
        load_events(test_path)

    except ValueError as error:
        assert "Field 'username' must be a string" in str(error), \
            "Incorrect username type error message"

        print("Expected error:", error)
        print("[PASS] Invalid username data type test")

    else:
        raise AssertionError(
            "Expected ValueError was not raised"
        )
    connection_event = valid_event.copy()
    connection_event["event_type"] = "connection_received"
    connection_event.pop("username")

    test_path.write_text(
        json.dumps(connection_event) + "\n",
        encoding="utf-8"
    )

    events = load_events(test_path)

    assert len(events) == 1, "Incorrect event count"

    assert events[0]["event_type"] == "connection_received", \
        "Incorrect event type"

    assert "username" not in events[0], \
        "Unexpected username field"

    print("[PASS] Connection event without username test")

    invalid_event = valid_event.copy()
    invalid_event["event_type"] = "authentication_success"

    test_path.write_text(
        json.dumps(invalid_event) + "\n",
        encoding="utf-8"
    )

    try:
        load_events(test_path)

    except ValueError as error:
        assert "Unknown event type" in str(error), \
            "Incorrect event type error message"

        print("Expected error:", error)
        print("[PASS] Unknown event type test")

    else:
        raise AssertionError(
            "Expected ValueError was not raised"
        )
    invalid_event = valid_event.copy()
    invalid_event["source_ip"] = "192.168.195.500"

    test_path.write_text(
        json.dumps(invalid_event) + "\n",
        encoding="utf-8"
    )

    try:
        load_events(test_path)

    except ValueError as error:
        assert "Invalid source IP address" in str(error), \
            "Incorrect IP address error message"

        print("Expected error:", error)
        print("[PASS] Invalid IP address test")

    else:
        raise AssertionError(
            "Expected ValueError was not raised"
        )

    invalid_event = valid_event.copy()
    invalid_event["timestamp"] = "2026-13-12T12:00:00+00:00"

    test_path.write_text(
        json.dumps(invalid_event) + "\n",
        encoding="utf-8"
    )

    try:
        load_events(test_path)

    except ValueError as error:
        assert "Invalid timestamp format" in str(error), \
            "Incorrect timestamp error message"

        print("Expected error:", error)
        print("[PASS] Invalid timestamp test")

    else:
        raise AssertionError(
            "Expected ValueError was not raised"
        )

    invalid_event = valid_event.copy()
    invalid_event["timestamp"] = "2026-12-12T12:00:00"

    test_path.write_text(
        json.dumps(invalid_event) + "\n",
        encoding="utf-8"
    )

    try:
        load_events(test_path)

    except ValueError as error:
        assert "Timestamp must contain timezone information" in str(error), \
            "Incorrect timezone error message"

        print("Expected error:", error)
        print("[PASS] Missing timezone test")

    else:
        raise AssertionError(
            "Expected ValueError was not raised"
        )
    event_a = valid_event.copy()
    event_a["timestamp"] = "2026-12-12T12:00:30+00:00"

    event_b = valid_event.copy()
    event_b["timestamp"] = "2026-12-12T12:00:10+00:00"

    event_c = valid_event.copy()
    event_c["timestamp"] = "2026-12-12T12:00:20+00:00"
    test_path.write_text(
        json.dumps(event_a) + "\n"
        + json.dumps(event_b) + "\n"
        + json.dumps(event_c) + "\n",
        encoding="utf-8"
    )

    events = load_events(test_path)

    assert len(events) == 3, "Incorrect event count"

    timestamps = [
        event["timestamp"] for event in events
    ]

    assert timestamps == sorted(timestamps), \
        "Events are not chronologically sorted"

    for timestamp in timestamps:
        print(timestamp.isoformat())

    print("[PASS] Chronological sorting test")
    error_event = {
        "timestamp": "2026-12-13T10:43:35+00:00",
        "event_type": "connection_error",
        "source_ip": "192.168.195.131",
        "error_type": "SSHException"
    }

    test_path.write_text(
        json.dumps(error_event) + "\n",
        encoding="utf-8"
    )

    events = load_events(test_path)

    assert len(events) == 1, \
        "Connection error event was not loaded"

    assert events[0]["event_type"] == "connection_error", \
        "Incorrect event type"

    print("[PASS] Connection error event loading test")