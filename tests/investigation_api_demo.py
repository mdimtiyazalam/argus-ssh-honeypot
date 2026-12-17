from datetime import datetime, timezone, timedelta
from unittest.mock import patch

from dashboard.app import app


# ========================================
# 1. Test Client Configuration
# ========================================

client = app.test_client()

BASE_URL = "/api/investigation"


# ========================================
# 2. Controlled Test Data
# ========================================

SOURCE_IP = "192.168.195.131"

SESSION_ID = "11111111-1111-4111-8111-111111111111"

timestamp = datetime(
    2026, 12, 16, 12, 0, 0,
    tzinfo=timezone.utc
)

events = [
    {
        "timestamp": timestamp,
        "event_type": "connection_received",
        "session_id": SESSION_ID,
        "source_ip": SOURCE_IP,
        "source_port": 45000
    },
    {
        "timestamp": timestamp + timedelta(seconds=2),
        "event_type": "authentication_failed",
        "session_id": SESSION_ID,
        "source_ip": SOURCE_IP,
        "source_port": 45000,
        "username": "root",
        "authentication_method": "password",
        "result": "failed"
    },
    {
        "timestamp": timestamp + timedelta(seconds=4),
        "event_type": "connection_error",
        "session_id": SESSION_ID,
        "source_ip": SOURCE_IP,
        "source_port": 45000,
        "error_type": "SSHException"
    },
    {
        "timestamp": timestamp + timedelta(seconds=5),
        "event_type": "connection_closed",
        "session_id": SESSION_ID,
        "source_ip": SOURCE_IP,
        "source_port": 45000
    }
]

alerts = [
    {
        "timestamp": (
            timestamp + timedelta(seconds=2)
        ).isoformat(),
        "rule_id": "SSH-001",
        "severity": "HIGH",
        "source_ip": SOURCE_IP
    }
]


# ========================================
# 3. Response Validation Helper
# ========================================

def validate_response(response, expected_status):

    assert response.status_code == expected_status, (
        f"Expected HTTP {expected_status}, "
        f"received HTTP {response.status_code}"
    )

    assert response.is_json, (
        "Response is not valid JSON"
    )

    return response.get_json()


# ========================================
# 4. Investigation Category Tests
# ========================================

expected_counts = {
    "connections": 1,
    "authentications": 1,
    "alerts": 1,
    "sources": 1,
    "sessions": 1,
    "events": 4,
    "errors": 1,
    "closures": 1
}

with patch(
    "dashboard.app.load_dashboard_events",
    return_value=events
), patch(
    "dashboard.app.load_dashboard_alerts",
    return_value=alerts
):

    for category, expected_count in expected_counts.items():

        response = client.get(
            f"{BASE_URL}/{category}"
        )

        data = validate_response(response, 200)

        assert data["category"] == category

        assert isinstance(data["records"], list)

        assert data["count"] == expected_count

        assert len(data["records"]) == expected_count

        print(f"[PASS] {category} category")


# ========================================
# 5. Individual Session Inspection
# ========================================

with patch(
    "dashboard.app.load_dashboard_events",
    return_value=events
):

    response = client.get(
        f"{BASE_URL}/sessions/{SESSION_ID}"
    )

    data = validate_response(response, 200)

    assert data["session_id"] == SESSION_ID
    assert data["source_ip"] == SOURCE_IP
    assert data["source_port"] == 45000

    assert data["total_events"] == 4
    assert data["failed_authentications"] == 1
    assert data["connection_errors"] == 1

    assert data["status"] == "closed"
    assert data["usernames"] == ["root"]

    assert data["observed_duration_seconds"] == 5.0

    event_types = [
        event["event_type"]
        for event in data["events"]
    ]

    assert event_types == [
        "connection_received",
        "authentication_failed",
        "connection_error",
        "connection_closed"
    ]

    assert all(
        event["session_id"] == SESSION_ID
        for event in data["events"]
    )

print("[PASS] Individual session inspection")


# ========================================
# 6. Individual Source IP Inspection
# ========================================

with patch(
    "dashboard.app.load_dashboard_events",
    return_value=events
), patch(
    "dashboard.app.load_dashboard_alerts",
    return_value=alerts
):

    response = client.get(
        f"{BASE_URL}/sources/{SOURCE_IP}"
    )

    data = validate_response(response, 200)

    summary = data["summary"]

    assert summary["source_ip"] == SOURCE_IP

    assert summary["total_events"] == 4
    assert summary["total_connections"] == 1
    assert summary["failed_authentications"] == 1
    assert summary["connection_errors"] == 1
    assert summary["closed_connections"] == 1

    assert summary["total_alerts"] == 1
    assert summary["unique_usernames"] == 1

    assert summary["targeted_usernames"] == {
        "root": 1
    }

    assert summary["severity_distribution"]["HIGH"] == 1

    assert len(data["sessions"]) == 1
    assert len(data["authentication_records"]) == 1
    assert len(data["alerts"]) == 1

print("[PASS] Individual source IP inspection")


# ========================================
# 7. Alert Rule Enrichment
# ========================================

with patch(
    "dashboard.app.load_dashboard_alerts",
    return_value=alerts
):

    response = client.get(
        f"{BASE_URL}/alerts"
    )

    data = validate_response(response, 200)

    alert = data["records"][0]

    assert alert["rule_id"] == "SSH-001"
    assert alert["severity"] == "HIGH"

    assert alert["configured_threshold"] == 5
    assert alert["configured_window_seconds"] == 60

print("[PASS] Alert rule enrichment")


# ========================================
# 8. Empty Dataset Handling
# ========================================

with patch(
    "dashboard.app.load_dashboard_events",
    return_value=[]
), patch(
    "dashboard.app.load_dashboard_alerts",
    return_value=[]
):

    for category in expected_counts:

        response = client.get(
            f"{BASE_URL}/{category}"
        )

        data = validate_response(response, 200)

        assert data["category"] == category
        assert data["count"] == 0
        assert data["records"] == []

print("[PASS] Empty dataset handling")


# ========================================
# 9. Invalid Investigation Category
# ========================================

response = client.get(
    f"{BASE_URL}/invalid-category"
)

data = validate_response(response, 404)

assert data == {
    "error": "Unknown investigation category"
}

print("[PASS] Invalid investigation category")


# ========================================
# 10. Invalid Source IP Address
# ========================================

response = client.get(
    f"{BASE_URL}/sources/999.999.999.999"
)

data = validate_response(response, 400)

assert data == {
    "error": "Invalid IP address"
}

print("[PASS] Invalid source IP address")


# ========================================
# 11. Nonexistent Session
# ========================================

with patch(
    "dashboard.app.load_dashboard_events",
    return_value=events
):

    response = client.get(
        f"{BASE_URL}/sessions/"
        "22222222-2222-4222-8222-222222222222"
    )

    data = validate_response(response, 404)

    assert data == {
        "error": "Session not found"
    }

print("[PASS] Nonexistent session handling")


# ========================================
# 12. Nonexistent Source IP
# ========================================

with patch(
    "dashboard.app.load_dashboard_events",
    return_value=events
), patch(
    "dashboard.app.load_dashboard_alerts",
    return_value=alerts
):

    response = client.get(
        f"{BASE_URL}/sources/192.0.2.100"
    )

    data = validate_response(response, 404)

    assert data == {
        "error": "Source IP not found"
    }

print("[PASS] Nonexistent source IP handling")


# ========================================
# 13. Investigation Data Loading Failure
# ========================================

with patch(
    "dashboard.app.load_dashboard_events",
    side_effect=FileNotFoundError(
        "/internal/logs/events.jsonl"
    )
):

    response = client.get(
        f"{BASE_URL}/connections"
    )

    data = validate_response(response, 500)

    assert data == {
        "error": "Unable to load investigation data"
    }

    assert "/internal/logs/events.jsonl" not in (
        response.get_data(as_text=True)
    )

print("[PASS] Investigation data failure handling")


# ========================================
# 14. Session Data Loading Failure
# ========================================

with patch(
    "dashboard.app.load_dashboard_events",
    side_effect=ValueError(
        "Internal session validation failure"
    )
):

    response = client.get(
        f"{BASE_URL}/sessions/{SESSION_ID}"
    )

    data = validate_response(response, 500)

    assert data == {
        "error": "Unable to load session details"
    }

    assert "Internal session validation failure" not in (
        response.get_data(as_text=True)
    )

print("[PASS] Session data failure handling")


# ========================================
# 15. Source Data Loading Failure
# ========================================

with patch(
    "dashboard.app.load_dashboard_events",
    return_value=events
), patch(
    "dashboard.app.load_dashboard_alerts",
    side_effect=PermissionError(
        "Internal alert permission failure"
    )
):

    response = client.get(
        f"{BASE_URL}/sources/{SOURCE_IP}"
    )

    data = validate_response(response, 500)

    assert data == {
        "error": "Unable to load source details"
    }

    assert "Internal alert permission failure" not in (
        response.get_data(as_text=True)
    )

print("[PASS] Source data failure handling")


# ========================================
# 16. Alert Data Loading Failure
# ========================================

with patch(
    "dashboard.app.load_dashboard_alerts",
    side_effect=ValueError(
        "Internal alert parsing failure"
    )
):

    response = client.get(
        f"{BASE_URL}/alerts"
    )

    data = validate_response(response, 500)

    assert data == {
        "error": "Unable to load investigation data"
    }

    assert "Internal alert parsing failure" not in (
        response.get_data(as_text=True)
    )

print("[PASS] Alert data failure handling")


# ========================================
# 17. Final Test Summary
# ========================================

print()
print("=" * 55)
print("ARGUS - Investigation API Verification")
print("=" * 55)
print("Investigation category tests: 8/8")
print("Inspection and enrichment tests: 3/3")
print("Empty dataset tests: 8/8")
print("Invalid and nonexistent input tests: 4/4")
print("Internal failure handling tests: 4/4")
print("Total test scenarios passed: 27/27")
print("All investigation API checks passed")
print("=" * 55)