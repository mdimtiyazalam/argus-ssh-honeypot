import json
import tempfile
from pathlib import Path
import stat
from detection.detection_engine import save_alerts
alerts = [
    {
        "rule_id": "SSH-001",
        "severity": "HIGH",
        "source_ip": "192.168.195.131"
    },
    {
        "rule_id": "SSH-002",
        "severity": "MEDIUM",
        "source_ip": "192.168.195.131"
    }
]
with tempfile.TemporaryDirectory() as temp_dir:
    test_path = Path(temp_dir) / "alerts.jsonl"

    print("Temporary directory:", temp_dir)
    print("Test alert file:", test_path)

    save_alerts(alerts, test_path)

    assert test_path.is_file(), "Alert file was not created"
    print("[PASS] Alert file creation test")
    with test_path.open("r", encoding="utf-8") as file:
        stored_alerts = [
            json.loads(line)
            for line in file
        ]

    assert len(stored_alerts) == len(alerts), "Incorrect alert count"
    print("[PASS] JSONL validation test")

    assert stored_alerts == alerts, "Stored alert data does not match original data"
    print("[PASS] Alert data integrity test")

    save_alerts(alerts, test_path)
    save_alerts(alerts, test_path)

    with test_path.open("r", encoding="utf-8") as file:
        stored_alerts = [
            json.loads(line)
            for line in file
        ]

    assert len(stored_alerts) == len(alerts), "Duplicate alerts detected"
    assert stored_alerts == alerts, "Alert data changed after replacement"

    print("[PASS] Duplicate prevention test")

    save_alerts([], test_path)

    assert test_path.is_file(), "Empty alert file was not created"

    assert test_path.stat().st_size == 0, "Alert file is not empty"

    print("[PASS] Empty alerts test")

    save_alerts(alerts, test_path)

    permissions = stat.S_IMODE(test_path.stat().st_mode)

    print("Alert file permissions:", oct(permissions))

    assert permissions == 0o600, "Insecure alert file permissions"

    print("[PASS] Alert file permissions test")

    original_content = test_path.read_text(encoding="utf-8")

    invalid_alerts = [
        alerts[0],
        {"invalid_data": {"root", "admin"}}
    ]

    try:
        save_alerts(invalid_alerts, test_path)

    except TypeError:
        print("Expected serialization error occurred")

    else:
        raise AssertionError("Expected TypeError was not raised")

    assert test_path.read_text(encoding="utf-8") == original_content, \
        "Original alert file was modified after failure"

    print("[PASS] Alert failure recovery test")

    remaining_temp_files = list(
        Path(temp_dir).glob("alerts_*.tmp")
    )

    assert len(remaining_temp_files) == 0, "Temporary files were not cleaned up"

    print("[PASS] Temporary file cleanup test")