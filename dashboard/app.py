from datetime import datetime, timezone
from ipaddress import ip_address

from flask import Flask, jsonify, render_template

from dashboard.data_loader import (
    load_dashboard_events,
    load_dashboard_alerts,
    calculate_statistics
)

from dashboard.investigation import (
    serialize_event,
    get_connection_records,
    get_authentication_records,
    get_session_records,
    get_session_details,
    get_alert_records,
    get_source_records,
    get_source_details
)


app = Flask(__name__)


@app.route("/api/statistics")
def api_statistics():

    try:

        events = load_dashboard_events()
        alerts = load_dashboard_alerts()

        statistics = calculate_statistics(
            events,
            alerts
        )

        return jsonify(statistics)

    except (OSError, ValueError):

        app.logger.exception(
            "Failed to load dashboard data"
        )

        return jsonify({
            "error": "Unable to load dashboard data"
        }), 500


@app.route("/")
def home():

    try:

        events = load_dashboard_events()
        alerts = load_dashboard_alerts()

        statistics = calculate_statistics(
            events,
            alerts
        )

        # Record when dashboard data was loaded
        data_loaded_at = datetime.now(
            timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S UTC")

        return render_template(
            "index.html",
            statistics=statistics,
            data_loaded_at=data_loaded_at
        )

    except (OSError, ValueError):

        app.logger.exception(
            "Failed to load dashboard data"
        )

        return "Unable to load dashboard data", 500


@app.route("/api/investigation/<category>")
def api_investigation(category):

    allowed_categories = {
        "connections",
        "authentications",
        "alerts",
        "sources",
        "sessions",
        "events",
        "errors",
        "closures"
    }

    if category not in allowed_categories:

        return jsonify({
            "error": "Unknown investigation category"
        }), 404

    try:

        if category == "alerts":

            alerts = load_dashboard_alerts()
            records = get_alert_records(alerts)

        else:

            events = load_dashboard_events()

            if category == "connections":

                records = get_connection_records(events)

            elif category == "authentications":

                records = get_authentication_records(events)

            elif category == "sessions":

                records = get_session_records(events)

            elif category == "sources":

                alerts = load_dashboard_alerts()

                records = get_source_records(
                    events,
                    alerts
                )

            elif category == "events":

                records = [
                    serialize_event(event)
                    for event in reversed(events)
                ]

            elif category == "errors":

                records = [
                    serialize_event(event)
                    for event in reversed(events)
                    if event["event_type"] == "connection_error"
                ]

            elif category == "closures":

                records = [
                    serialize_event(event)
                    for event in reversed(events)
                    if event["event_type"] == "connection_closed"
                ]

        return jsonify({
            "category": category,
            "count": len(records),
            "records": records
        })

    except (OSError, ValueError):

        app.logger.exception(
            "Failed to load investigation records"
        )

        return jsonify({
            "error": "Unable to load investigation data"
        }), 500


@app.route("/api/investigation/sessions/<session_id>")
def api_session_details(session_id):

    try:

        events = load_dashboard_events()

        session = get_session_details(
            events,
            session_id
        )

        if session is None:

            return jsonify({
                "error": "Session not found"
            }), 404

        return jsonify(session)

    except (OSError, ValueError):

        app.logger.exception(
            "Failed to load session details"
        )

        return jsonify({
            "error": "Unable to load session details"
        }), 500


@app.route("/api/investigation/sources/<source_ip>")
def api_source_details(source_ip):

    try:

        ip_address(source_ip)

    except ValueError:

        return jsonify({
            "error": "Invalid IP address"
        }), 400

    try:

        events = load_dashboard_events()
        alerts = load_dashboard_alerts()

        details = get_source_details(
            events,
            alerts,
            source_ip
        )

        if details is None:

            return jsonify({
                "error": "Source IP not found"
            }), 404

        return jsonify(details)

    except (OSError, ValueError):

        app.logger.exception(
            "Failed to load source details"
        )

        return jsonify({
            "error": "Unable to load source details"
        }), 500


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )