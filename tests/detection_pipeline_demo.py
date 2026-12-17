import json
import tempfile
from pathlib import Path

from detection.detection_engine import main
with tempfile.TemporaryDirectory() as temp_dir:
    input_path = Path(temp_dir) / "events.jsonl"
    output_path = Path(temp_dir) / "alerts.jsonl"
    original_alerts = '{"rule_id": "SSH-002"}\n'

    output_path.write_text(
        original_alerts,
        encoding="utf-8"
    )

    result = main(input_path, output_path)

    assert result == 1, "Incorrect failure status"

    assert output_path.read_text(
        encoding="utf-8"
    ) == original_alerts, "Existing alerts were modified"

    print("[PASS] Missing event file pipeline test")

    input_path.write_text(
        '{"event_type": "authentication_failed"\n',
        encoding="utf-8"
    )

    result = main(input_path, output_path)

    assert result == 1, "Incorrect failure status"

    assert output_path.read_text(
        encoding="utf-8"
    ) == original_alerts, "Existing alerts were modified"

    print("[PASS] Malformed JSON pipeline test")
    valid_event = {
        "timestamp": "2026-12-12T12:00:00+00:00",
        "event_type": "authentication_failed",
        "source_ip": "192.168.195.131",
        "username": "root"
    }

    input_path.write_text(
        json.dumps(valid_event) + "\n",
        encoding="utf-8"
    )

    invalid_output_path = Path(temp_dir) / "invalid_output"
    invalid_output_path.mkdir()

    result = main(input_path, invalid_output_path)

    assert result == 1, "Incorrect storage failure status"

    assert invalid_output_path.is_dir(), \
        "Output directory was modified"

    print("[PASS] Alert storage failure pipeline test")
    events = []

    for second in range(0, 50, 10):
        event = valid_event.copy()
        event["timestamp"] = (
            f"2026-12-12T12:00:{second:02d}+00:00"
        )

        events.append(event)

    input_path.write_text(
        "".join(json.dumps(event) + "\n" for event in events),
        encoding="utf-8"
    )

    result = main(input_path, output_path)

    assert result == 0, "Incorrect success status"

    stored_alerts = [
        json.loads(line)
        for line in output_path.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    assert len(stored_alerts) == 1, "Incorrect alert count"

    assert stored_alerts[0]["rule_id"] == "SSH-001", \
        "Incorrect detection rule triggered"

    print("[PASS] Successful detection pipeline test")
    input_path.write_text("", encoding="utf-8")

    result = main(input_path, output_path)

    assert result == 0, "Incorrect success status"

    assert output_path.is_file(), \
        "Alert file does not exist"

    assert output_path.stat().st_size == 0, \
        "Alert file should be empty"

    print("[PASS] Empty event file pipeline test")
    input_path.write_text(
        "".join(json.dumps(event) + "\n" for event in events),
        encoding="utf-8"
    )

    result = main(input_path, output_path)
    assert result == 0, "First execution failed"

    first_content = output_path.read_text(encoding="utf-8")

    result = main(input_path, output_path)
    assert result == 0, "Second execution failed"

    second_content = output_path.read_text(encoding="utf-8")

    assert first_content == second_content, \
        "Alert content changed after repeated execution"

    assert len(second_content.splitlines()) == 1, \
        "Duplicate alerts detected"

    print("[PASS] Pipeline duplicate prevention test")