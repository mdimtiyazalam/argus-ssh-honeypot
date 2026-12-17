
import json
import re
import unittest

from datetime import datetime, timezone
from unittest.mock import patch

from dashboard.app import app


class DashboardFrontendTests(unittest.TestCase):

    def setUp(self):
        self.client = app.test_client()

        self.timestamp = datetime(
            2026, 12, 13, 10, 0,
            tzinfo=timezone.utc
        )

        self.source_ip = "192.168.195.131"

        self.events = [
            {
                "timestamp": self.timestamp,
                "event_type": "connection_received",
                "source_ip": self.source_ip
            },
            {
                "timestamp": self.timestamp,
                "event_type": "authentication_failed",
                "source_ip": self.source_ip,
                "username": "root"
            },
            {
                "timestamp": self.timestamp,
                "event_type": "connection_closed",
                "source_ip": self.source_ip
            }
        ]

        self.alerts = [
            {
                "timestamp": "2026-12-13T10:00:00+00:00",
                "rule_id": "SSH-001",
                "rule_name": "Repeated SSH authentication failures",
                "severity": "HIGH",
                "source_ip": self.source_ip,
                "event_count": 5,
                "window_seconds": 60
            }
        ]

    def render_dashboard(self, events, alerts):

        with patch(
            "dashboard.app.load_dashboard_events",
            return_value=events
        ), patch(
            "dashboard.app.load_dashboard_alerts",
            return_value=alerts
        ):
            return self.client.get("/")

    # Test 1: Normal dashboard rendering

    def test_normal_dashboard(self):

        response = self.render_dashboard(
            self.events,
            self.alerts
        )

        self.assertEqual(response.status_code, 200)

        self.assertIn(
            "text/html",
            response.content_type
        )

        self.assertIn(
            "ARGUS",
            response.get_data(as_text=True)
        )

    # Test 2: Metric values

    def test_metric_values(self):

        response = self.render_dashboard(
            self.events,
            self.alerts
        )

        html = response.get_data(as_text=True)

        values = re.findall(
            r'<h3 class="metric-value">\s*(\d+)\s*</h3>',
            html
        )

        self.assertEqual(
            values,
            ["1", "1", "1", "1"]
        )

    # Test 3: Empty dashboard

    def test_empty_dashboard(self):

        response = self.render_dashboard([], [])

        html = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)

        self.assertIn("empty-donut", html)

        self.assertIn(
            "No source connections recorded.",
            html
        )

        self.assertIn(
            "No failed authentication attempts recorded.",
            html
        )

        self.assertIn(
            "No detection alerts recorded.",
            html
        )

    # Test 4: HTML injection protection

    def test_username_html_escaping(self):

        unsafe_username = "<script>alert(1)</script>"

        events = [
            {
                "timestamp": self.timestamp,
                "event_type": "authentication_failed",
                "source_ip": self.source_ip,
                "username": unsafe_username
            }
        ]

        response = self.render_dashboard(events, [])

        html = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)

        self.assertNotIn(unsafe_username, html)

        self.assertIn(
            "&lt;script&gt;alert(1)&lt;/script&gt;",
            html
        )

    # Test 5: Embedded timeline JSON

    def test_timeline_json(self):

        response = self.render_dashboard(
            self.events,
            self.alerts
        )

        html = response.get_data(as_text=True)

        match = re.search(
            r'<script type="application/json"'
            r'\s+id="timeline-data">\s*(.*?)\s*</script>',
            html,
            re.DOTALL
        )

        self.assertIsNotNone(match)

        timeline = json.loads(match.group(1))

        self.assertEqual(len(timeline), 1)

        self.assertEqual(
            timeline[0]["connections"],
            1
        )

        self.assertEqual(
            timeline[0]["failed_authentications"],
            1
        )

        self.assertEqual(
            timeline[0]["alerts"],
            1
        )

    # Test 6: Recent alert ordering

    def test_recent_alert_ordering(self):

        older_alert = self.alerts[0].copy()

        newer_alert = self.alerts[0].copy()

        newer_alert["timestamp"] = (
            "2026-12-13T11:00:00+00:00"
        )

        response = self.render_dashboard(
            self.events,
            [older_alert, newer_alert]
        )

        html = response.get_data(as_text=True)

        older_position = html.find(
            older_alert["timestamp"]
        )

        newer_position = html.find(
            newer_alert["timestamp"]
        )

        self.assertNotEqual(older_position, -1)
        self.assertNotEqual(newer_position, -1)

        self.assertLess(
            newer_position,
            older_position
        )

    # Test 7: Missing log file

    def test_missing_log_file(self):

        with patch(
            "dashboard.app.load_dashboard_events",
            side_effect=FileNotFoundError(
                "Missing test log"
            )
        ), patch("dashboard.app.app.logger.exception"):

            response = self.client.get("/")

        self.assertEqual(response.status_code, 500)

        self.assertEqual(
            response.get_data(as_text=True),
            "Unable to load dashboard data"
        )

    # Test 8: Corrupted log data

    def test_corrupted_log_data(self):

        with patch(
            "dashboard.app.load_dashboard_events",
            side_effect=ValueError(
                "Invalid test log"
            )
        ), patch("dashboard.app.app.logger.exception"):

            response = self.client.get("/")

        self.assertEqual(response.status_code, 500)

        self.assertEqual(
            response.get_data(as_text=True),
            "Unable to load dashboard data"
        )

    # Test 9: CSS availability

    def test_css_availability(self):

        response = self.client.get(
            "/static/style.css"
        )

        self.assertEqual(response.status_code, 200)

        self.assertIn(
            "text/css",
            response.content_type
        )

        self.assertIn(
            ".metric-card",
            response.get_data(as_text=True)
        )

        response.close()

    # Test 10: JavaScript availability

    def test_javascript_availability(self):

        response = self.client.get(
            "/static/dashboard.js"
        )

        self.assertEqual(response.status_code, 200)

        self.assertIn(
            "javascript",
            response.content_type
        )

        self.assertIn(
            "DOMContentLoaded",
            response.get_data(as_text=True)
        )

        response.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
