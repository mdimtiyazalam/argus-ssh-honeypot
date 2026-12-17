import json
import tempfile
from pathlib import Path

from dashboard.data_loader import read_jsonl, validate_alert

valid_alert = {
    "timestamp": "2026-12-13T10:23:33+00:00",
    "rule_id": "SSH-001",
    "rule_name": "Repeated SSH authentication failures",
    "severity": "HIGH",
    "source_ip": "192.168.195.131",
    "event_count": 5,
    "window_seconds": 60
}

with tempfile.TemporaryDirectory() as temp_dir:
    test_path = Path(temp_dir) / "test_alerts.jsonl"

    test_path.write_text(
        json.dumps(valid_alert) + "\n" +
        json.dumps(valid_alert) + "\n",
        encoding="utf-8"
    )

    records = read_jsonl(test_path)

    assert len(records) == 2
    assert records[0] == valid_alert
    assert records[1] == valid_alert

    print("[PASS] Valid JSONL file test")

    test_path.write_text("", encoding="utf-8")

    records = read_jsonl(test_path)

    assert records == []

    print("[PASS] Empty JSONL file test")

    missing_path = Path(temp_dir) / "missing.jsonl"

    try:
        read_jsonl(missing_path)
    except FileNotFoundError:
        print("[PASS] Missing JSONL file test")
    else:
        raise AssertionError("Missing file was not detected")

    test_path.write_text(
        json.dumps(valid_alert) + "\n" +
        '{"severity": }\n',
        encoding="utf-8"
    )

    try:
        read_jsonl(test_path)
    except ValueError as error:
        assert "line 2" in str(error)
        print("[PASS] Malformed JSON test")
    else:
        raise AssertionError("Malformed JSON was not detected")

    test_path.write_text(
        '["root", "admin"]\n',
        encoding="utf-8"
    )

    try:
        read_jsonl(test_path)
    except ValueError as error:
        assert "Expected a JSON object" in str(error)
        print("[PASS] Invalid record structure test")
    else:
        raise AssertionError("Invalid record structure was not detected")

    test_path.write_text(
        json.dumps(valid_alert) + "\n\n" +
        "   \n" +
        json.dumps(valid_alert) + "\n",
        encoding="utf-8"
    )

    records = read_jsonl(test_path)

    assert len(records) == 2

    print("[PASS] Blank line handling test")

    validate_alert(valid_alert)

    print("[PASS] Valid alert validation test")

    invalid_alert = valid_alert.copy()
    del invalid_alert["severity"]

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Missing alert field: severity" in str(error)
        print("[PASS] Missing required field test")
    else:
        raise AssertionError("Missing alert field was not detected")

    invalid_alert = valid_alert.copy()
    invalid_alert["event_count"] = "5"

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Invalid data type for alert field: event_count" in str(error)
        print("[PASS] Incorrect data type test")
    else:
        raise AssertionError("Incorrect data type was not detected")

    invalid_alert = valid_alert.copy()
    invalid_alert["severity"] = "UNKNOWN"

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Invalid alert severity" in str(error)
        print("[PASS] Invalid severity test")
    else:
        raise AssertionError("Invalid severity was not detected")

    invalid_alert = valid_alert.copy()
    invalid_alert["event_count"] = 0

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Event count must be positive" in str(error)
        print("[PASS] Invalid event count test")
    else:
        raise AssertionError("Invalid event count was not detected")

    invalid_alert = valid_alert.copy()
    invalid_alert["window_seconds"] = -60

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Detection window must be positive" in str(error)
        print("[PASS] Invalid detection window test")
    else:
        raise AssertionError("Invalid detection window was not detected")

    invalid_alert = valid_alert.copy()
    invalid_alert["timestamp"] = "invalid-date"

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Invalid alert timestamp" in str(error)
        print("[PASS] Invalid timestamp test")
    else:
        raise AssertionError("Invalid timestamp was not detected")

    invalid_alert = valid_alert.copy()
    invalid_alert["timestamp"] = "2026-12-13T10:23:33"

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Alert timestamp must include a timezone" in str(error)
        print("[PASS] Missing timezone test")
    else:
        raise AssertionError("Missing timezone was not detected")

    invalid_alert = valid_alert.copy()
    invalid_alert["source_ip"] = "192.168.195.999"

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Invalid alert source IP address" in str(error)
        print("[PASS] Invalid source IP test")
    else:
        raise AssertionError("Invalid source IP was not detected")

    invalid_alert = valid_alert.copy()
    invalid_alert["rule_id"] = "SSH-999"

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Unknown alert rule ID" in str(error)
        print("[PASS] Unknown rule ID test")
    else:
        raise AssertionError("Unknown rule ID was not detected")

    valid_ssh_002 = valid_alert.copy()

    valid_ssh_002.update({
        "rule_id": "SSH-002",
        "rule_name": "Multiple SSH username attempts",
        "severity": "MEDIUM",
        "event_count": 3,
        "unique_username_count": 3,
        "usernames": ["admin", "root", "testuser"]
    })

    validate_alert(valid_ssh_002)

    print("[PASS] Valid SSH-002 alert test")

    invalid_alert = valid_ssh_002.copy()
    del invalid_alert["usernames"]

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Invalid usernames list" in str(error)
        print("[PASS] Missing usernames list test")
    else:
        raise AssertionError("Missing usernames list was not detected")

    invalid_alert = valid_ssh_002.copy()
    invalid_alert["usernames"] = ["admin", "root", 123]

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Invalid username data type" in str(error)
        print("[PASS] Invalid username data type test")
    else:
        raise AssertionError("Invalid username type was not detected")

    invalid_alert = valid_ssh_002.copy()
    invalid_alert["unique_username_count"] = 4

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Inconsistent unique username count" in str(error)
        print("[PASS] Inconsistent username count test")
    else:
        raise AssertionError("Inconsistent username count was not detected")

    invalid_alert = valid_ssh_002.copy()
    invalid_alert["usernames"] = ["admin", "root", "root"]
    invalid_alert["unique_username_count"] = 2

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Duplicate usernames in alert" in str(error)
        print("[PASS] Duplicate usernames test")
    else:
        raise AssertionError("Duplicate usernames were not detected")

    invalid_alert = valid_ssh_002.copy()
    invalid_alert["event_count"] = 2

    try:
        validate_alert(invalid_alert)
    except ValueError as error:
        assert "Username count exceeds event count" in str(error)
        print("[PASS] Excessive username count test")
    else:
        raise AssertionError("Excessive username count was not detected")