
from datetime import datetime
from collections import Counter, defaultdict

from dashboard.data_loader import (
    load_dashboard_events,
    load_dashboard_alerts
)

from detection.rules import RULES


def serialize_event(event):

    record = event.copy()

    if isinstance(record.get("timestamp"), datetime):
        record["timestamp"] = record["timestamp"].isoformat()

    return record


def get_connection_records(events):

    connections = [
        serialize_event(event)
        for event in events
        if event["event_type"] == "connection_received"
    ]

    return connections[::-1]


def get_authentication_records(events):

    failures = [
        serialize_event(event)
        for event in events
        if event["event_type"] == "authentication_failed"
    ]

    return failures[::-1]


def group_sessions(events):

    sessions = defaultdict(list)

    for event in events:

        session_id = event.get("session_id")

        if not isinstance(session_id, str) or not session_id:
            raise ValueError("Invalid or missing session ID")

        sessions[session_id].append(event)

    return dict(sessions)


def get_session_records(events):

    grouped_sessions = group_sessions(events)

    records = []

    for session_id, session_events in grouped_sessions.items():

        ordered_events = sorted(
            session_events,
            key=lambda event: event["timestamp"]
        )

        first_event = ordered_events[0]
        last_event = ordered_events[-1]

        event_counts = Counter(
            event["event_type"]
            for event in ordered_events
        )

        usernames = sorted({
            event["username"]
            for event in ordered_events
            if event["event_type"] == "authentication_failed"
        })

        duration = (
            last_event["timestamp"] -
            first_event["timestamp"]
        ).total_seconds()

        record = {
            "session_id": session_id,
            "source_ip": first_event["source_ip"],
            "source_port": first_event.get("source_port"),
            "start_time": first_event["timestamp"].isoformat(),
            "last_event_time": last_event["timestamp"].isoformat(),
            "observed_duration_seconds": round(duration, 3),
            "total_events": len(ordered_events),
            "failed_authentications": event_counts[
                "authentication_failed"
            ],
            "connection_errors": event_counts[
                "connection_error"
            ],
            "usernames": usernames,
            "status": (
                "closed"
                if last_event["event_type"] == "connection_closed"
                else "incomplete"
            ),
            "events": [
                serialize_event(event)
                for event in ordered_events
            ]
        }

        records.append(record)

    return sorted(
        records,
        key=lambda record: datetime.fromisoformat(
            record["start_time"]
        ),
        reverse=True
    )


def get_session_details(events, session_id):

    for session in get_session_records(events):

        if session["session_id"] == session_id:
            return session

    return None


def get_alert_records(alerts):

    records = []

    for alert in alerts:

        record = alert.copy()

        rule = RULES.get(alert["rule_id"], {})

        record["configured_threshold"] = rule.get(
            "threshold"
        )

        record["configured_window_seconds"] = rule.get(
            "window"
        )

        records.append(record)

    return sorted(
        records,
        key=lambda record: datetime.fromisoformat(
            record["timestamp"]
        ),
        reverse=True
    )


def get_source_records(events, alerts):

    grouped_events = defaultdict(list)
    grouped_alerts = defaultdict(list)

    for event in events:
        grouped_events[event["source_ip"]].append(event)

    for alert in alerts:
        grouped_alerts[alert["source_ip"]].append(alert)

    records = []

    for source_ip, source_events in grouped_events.items():

        ordered_events = sorted(
            source_events,
            key=lambda event: event["timestamp"]
        )

        event_counts = Counter(
            event["event_type"]
            for event in ordered_events
        )

        username_counts = Counter(
            event["username"]
            for event in ordered_events
            if event["event_type"] == "authentication_failed"
        )

        source_alerts = grouped_alerts.get(source_ip, [])

        severity_counts = Counter(
            alert["severity"]
            for alert in source_alerts
        )

        record = {
            "source_ip": source_ip,
            "first_seen": ordered_events[0][
                "timestamp"
            ].isoformat(),
            "last_seen": ordered_events[-1][
                "timestamp"
            ].isoformat(),
            "total_events": len(ordered_events),
            "total_connections": event_counts[
                "connection_received"
            ],
            "failed_authentications": event_counts[
                "authentication_failed"
            ],
            "connection_errors": event_counts[
                "connection_error"
            ],
            "closed_connections": event_counts[
                "connection_closed"
            ],
            "total_alerts": len(source_alerts),
            "unique_usernames": len(username_counts),
            "targeted_usernames": dict(username_counts),
            "severity_distribution": {
                level: severity_counts[level]
                for level in [
                    "CRITICAL",
                    "HIGH",
                    "MEDIUM",
                    "LOW"
                ]
            }
        }

        records.append(record)

    return sorted(
        records,
        key=lambda record: (
            -record["total_connections"],
            record["source_ip"]
        )
    )


def get_source_details(events, alerts, source_ip):

    source_events = [
        event
        for event in events
        if event["source_ip"] == source_ip
    ]

    source_alerts = [
        alert
        for alert in alerts
        if alert["source_ip"] == source_ip
    ]

    if not source_events:
        return None

    summary = get_source_records(
        source_events,
        source_alerts
    )[0]

    return {
        "summary": summary,
        "sessions": get_session_records(source_events),
        "authentication_records": get_authentication_records(
            source_events
        ),
        "alerts": get_alert_records(source_alerts)
    }
