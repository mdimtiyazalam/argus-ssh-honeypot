import json
from pathlib import Path
from collections import defaultdict

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "logs" / "events.jsonl"
def validate_sequence(event_types):
    connection_errors = event_types.count("connection_error")

    return (
        len(event_types) >= 2
        and event_types[0] == "connection_received"
        and event_types[-1] == "connection_closed"
        and all(
            event_type in {"authentication_failed", "connection_error"}
            for event_type in event_types[1:-1]
        )
        and connection_errors <= 1
        and (
            connection_errors == 0
            or event_types[-2] == "connection_error"
        )
    )

def main():
    sessions = defaultdict(list)
    total_events = 0

    with LOG_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            event = json.loads(line)
            sessions[event["session_id"]].append(event)
            total_events += 1

    print(f"Total valid JSON records: {total_events}")
    print(f"Total unique sessions: {len(sessions)}")
    print()

    valid_sessions = 0
    total_failed_attempts = 0
    total_connection_errors = 0

    for session_id, events in sessions.items():

        event_types = [event["event_type"] for event in events]

        endpoints = {
            (event["source_ip"], event["source_port"])
            for event in events
        }

        failed_attempts = event_types.count("authentication_failed")
        connection_errors = event_types.count("connection_error")
        total_failed_attempts += failed_attempts
        total_connection_errors += connection_errors

        valid_sequence = validate_sequence(event_types)

        if valid_sequence and len(endpoints) == 1:
            status = "PASS"
            valid_sessions += 1
        else:
            status = "FAIL"

        print(f"Session ID: {session_id}")
        print(f"Source IP: {events[0]['source_ip']}")
        print(f"Source port: {events[0]['source_port']}")
        print(f"Total events: {len(events)}")
        print(f"Failed authentication attempts: {failed_attempts}")
        print(f"Connection errors: {connection_errors}")
        print(f"Validation: {status}")
        print()

    print("========== Overall Session Summary ==========")
    print(f"Total events: {total_events}")
    print(f"Total sessions: {len(sessions)}")
    print(f"Total failed authentication attempts: {total_failed_attempts}")
    print(f"Total connection errors: {total_connection_errors}")
    print(f"Valid sessions: {valid_sessions}/{len(sessions)}")

    if sessions and valid_sessions == len(sessions):
        print("All log validation checks passed")
    else:
        print("Log validation failed")
        raise SystemExit(1)

if __name__ == "__main__":
    main()