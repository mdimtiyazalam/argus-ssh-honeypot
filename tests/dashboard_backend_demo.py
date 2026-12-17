from unittest.mock import patch
from datetime import datetime, timezone
from dashboard.app import app

client = app.test_client()

with patch(
    "dashboard.app.load_dashboard_events",
    return_value=[]
), patch(
    "dashboard.app.load_dashboard_alerts",
    return_value=[]
):
    response = client.get("/api/statistics")

    assert response.status_code == 200
    assert response.is_json

    data = response.get_json()

    assert data["total_events"] == 0
    assert data["total_connections"] == 0
    assert data["total_alerts"] == 0

print("[PASS] Successful HTTP response")

timestamp = datetime(
    2026, 12, 14, 10, 0, 0,
    tzinfo=timezone.utc
)

events = [
    {
        "timestamp": timestamp,
        "event_type": "connection_received",
        "source_ip": "192.168.195.131"
    },
    {
        "timestamp": timestamp,
        "event_type": "authentication_failed",
        "source_ip": "192.168.195.131",
        "username": "root"
    }
]

alerts = [
    {
        "timestamp": timestamp.isoformat(),
        "rule_id": "SSH-001",
        "severity": "HIGH"
    }
]

with patch(
    "dashboard.app.load_dashboard_events",
    return_value=events
), patch(
    "dashboard.app.load_dashboard_alerts",
    return_value=alerts
):
    response = client.get("/api/statistics")

    assert response.status_code == 200

    data = response.get_json()

    assert data["total_events"] == 2
    assert data["total_connections"] == 1
    assert data["failed_authentications"] == 1
    assert data["total_alerts"] == 1
    assert data["severity_distribution"]["HIGH"] == 1
    assert data["top_usernames"] == [["root", 1]]

print("[PASS] HTTP response with security records")

with patch(
    "dashboard.app.load_dashboard_events",
    side_effect=FileNotFoundError(
        "/internal/logs/events.jsonl"
    )
):
    response = client.get("/api/statistics")

    assert response.status_code == 500
    assert response.is_json

    data = response.get_json()

    assert data == {
        "error": "Unable to load dashboard data"
    }

    assert "/internal/logs/events.jsonl" not in (
        response.get_data(as_text=True)
    )

print("[PASS] Missing log file handling")

with patch(
    "dashboard.app.load_dashboard_events",
    side_effect=ValueError("Invalid JSON at line 5")
):
    response = client.get("/api/statistics")

    assert response.status_code == 500
    assert response.is_json

    assert response.get_json() == {
        "error": "Unable to load dashboard data"
    }

    assert "Invalid JSON at line 5" not in (
        response.get_data(as_text=True)
    )

print("[PASS] Corrupted log handling")

with patch(
    "dashboard.app.load_dashboard_events",
    return_value=[]
), patch(
    "dashboard.app.load_dashboard_alerts",
    side_effect=PermissionError("Permission denied")
):
    response = client.get("/api/statistics")

    assert response.status_code == 500
    assert response.is_json

    assert response.get_json() == {
        "error": "Unable to load dashboard data"
    }

    assert "Permission denied" not in (
        response.get_data(as_text=True)
    )

print("[PASS] Permission error handling")