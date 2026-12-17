(function () {
    "use strict";

    const ruleDefinitions = {
        "SSH-001": {
            eventType: "authentication_failed",
            metric: "Authentication failures",
            description:
                "Repeated failed SSH authentication attempts from the same source IP."
        },

        "SSH-002": {
            eventType: "authentication_failed",
            metric: "Distinct usernames",
            description:
                "Authentication attempts targeting multiple distinct usernames from the same source IP."
        },

        "SSH-003": {
            eventType: "connection_received",
            metric: "Connection attempts",
            description:
                "Multiple SSH connection attempts from the same source IP within a short time window."
        }
    };

    function parseTimestamp(timestamp) {
        const match = /^(.+T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$/
            .exec(timestamp);

        if (!match) {
            throw new Error("Invalid event timestamp");
        }

        const milliseconds = Date.parse(match[1] + match[3]);

        if (!Number.isFinite(milliseconds)) {
            throw new Error("Invalid event timestamp");
        }

        const microseconds = Number(
            (match[2] || "").padEnd(6, "0").slice(0, 6)
        );

        return milliseconds * 1000 + microseconds;
    }

    function correlateEvidence(alert, sessions) {
        const rule = ruleDefinitions[alert.rule_id];

        if (!rule) {
            throw new Error("Unsupported detection rule");
        }

        const endTime = parseTimestamp(alert.timestamp);

        const startTime =
            endTime - alert.window_seconds * 1000000;

        const events = sessions.flatMap(
            session => session.events
        );

        const evidence = events.filter(function (event) {
            const eventTime = parseTimestamp(event.timestamp);

            return (
                event.source_ip === alert.source_ip &&
                event.event_type === rule.eventType &&
                eventTime >= startTime &&
                eventTime <= endTime
            );
        });

        evidence.sort(function (first, second) {
            return (
                parseTimestamp(first.timestamp) -
                parseTimestamp(second.timestamp)
            );
        });

        const usernames = [...new Set(
            evidence
                .filter(event =>
                    event.event_type === "authentication_failed"
                )
                .map(event => event.username)
        )].sort();

        const observedCount =
            alert.rule_id === "SSH-002"
                ? usernames.length
                : evidence.length;

        const recordedCount =
            alert.rule_id === "SSH-002"
                ? alert.unique_username_count
                : alert.event_count;

        const usernamesMatch =
            alert.rule_id !== "SSH-002" ||
            JSON.stringify(usernames) ===
            JSON.stringify([...alert.usernames].sort());

        const evidenceMatches =
            observedCount === recordedCount &&
            evidence.length === alert.event_count &&
            usernamesMatch &&
            evidence.some(event =>
                parseTimestamp(event.timestamp) === endTime
            );

        return {
            alert: alert,
            description: rule.description,
            metric: rule.metric,
            observed_count: observedCount,
            recorded_count: recordedCount,
            evidence_matches: evidenceMatches,
            evidence: evidence,
            usernames: usernames,
            session_count: new Set(
                evidence.map(event => event.session_id)
            ).size
        };
    }

    async function loadAlert(alert, signal) {
        const response = await fetch(
            `/api/investigation/sources/${encodeURIComponent(alert.source_ip)}`,
            {
                method: "GET",
                cache: "no-store",
                signal: signal
            }
        );

        if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
        }

        const data = await response.json();

        if (!Array.isArray(data.sessions)) {
            throw new Error("Invalid source investigation response");
        }

        return correlateEvidence(alert, data.sessions);
    }

    // Log values are untrusted. Only insert them as text.
    function element(tag, text, className) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text != null) node.textContent = String(text);
        return node;
    }

    function username(value) {
        return value === "" ? "(empty username)" : value ?? "—";
    }

    function renderAlert(result, content, onBack, onSession, onSource, button) {
        const { alert, evidence, usernames, evidence_matches: matches } = result;
        const root = element("section", null, "argus-alert");
        const actions = element("div", null, "aa-row");
        const back = button("Back to alerts", onBack);
        actions.append(back, button("Inspect Source", onSource));
        const heading = element("div", null, "aa-row");
        const severity = element("span", alert.severity ?? "Unknown", "severity-badge");
        if (["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(alert.severity)) {
            severity.classList.add("severity-" + alert.severity.toLowerCase());
        }
        heading.append(element("h3", alert.rule_name || alert.rule_id), severity);
        root.append(actions, heading, element("p", result.description));

        const facts = element("dl", null, "aa-facts");
        function fact(label, value) {
            const item = element("div");
            item.append(element("dt", label), element("dd", value ?? "—"));
            facts.append(item);
        }
        fact("Rule ID", alert.rule_id);
        fact("Source IP", alert.source_ip);
        fact("Alert timestamp", alert.timestamp);
        fact("Recorded window", alert.window_seconds + " s");
        fact("Associated sessions", result.session_count);
        fact("Evidence events", evidence.length + " of " + alert.event_count + " recorded");
        root.append(facts);

        // Historical counts and today's configuration can differ.
        const panel = element("section", null, "aa-panel");
        panel.append(element("h4", "Why the rule triggered"));
        const metric = result.metric.toLowerCase();
        const recorded = result.recorded_count;
        const observed = result.observed_count;
        const threshold = alert.configured_threshold;
        const seconds = alert.configured_window_seconds;
        panel.append(element("p",
            "ARGUS recorded " + recorded + " " + metric + " from this IP within " +
            alert.window_seconds + " seconds. The window ends at the alert timestamp."));
        const counts = element("dl", null, "aa-facts");
        for (const [label, value] of [
            ["Recorded · " + metric, recorded],
            ["Observed · " + metric, observed],
            ["Current threshold", threshold == null ? "Unavailable" :
                threshold + (seconds == null ? " · window unknown" : " in " + seconds + " s")]
        ]) {
            const item = element("div");
            item.append(element("dt", label), element("dd", value));
            counts.append(item);
        }
        panel.append(counts);
        if (threshold != null && seconds === alert.window_seconds) {
            panel.append(element("p", recorded >= threshold
                ? "The recorded count meets the current threshold."
                : "The recorded count is below the current threshold. Settings may have changed."));
        } else {
            panel.append(element("p", "The current settings cannot be compared directly with this recorded window."));
        }
        if (alert.rule_id !== "SSH-003") {
            panel.append(element("h4", "Targeted usernames in reconstructed events"));
            const names = element("div", null, "aa-names");
            usernames.forEach(name => names.append(element("code", username(name))));
            if (!usernames.length) names.textContent = "None found";
            panel.append(names);
            if (alert.rule_id === "SSH-002" && !matches) {
                panel.append(element("p", "Recorded usernames · " + alert.usernames.map(username).join(", ")));
            }
        }
        root.append(panel);

        const status = element("div", null, matches ? "aa-match" : "aa-review");
        status.append(element("strong", matches ? "Correlation matched" : "Correlation mismatch"),
            element("p", matches
                ? "The reconstructed activity agrees with the alert. The alert stores no event IDs, so exact membership cannot be confirmed."
                : "The reconstructed activity differs from the alert. Check event counts, usernames where applicable and the final timestamp."));
        root.append(status, element("h4", "Reconstructed evidence · oldest first"));
        if (!evidence.length) {
            root.append(element("p", "No matching events in the recorded window."));
        } else {
            const wrap = element("div", null, "aa-scroll");
            wrap.tabIndex = 0;
            const table = element("table", null, "alerts-table investigation-table");
            table.setAttribute("aria-label", "Reconstructed alert evidence");
            const header = table.createTHead().insertRow();
            for (const label of ["Timestamp", "Event", "Username", "Session ID", "Action"]) {
                const th = element("th", label);
                th.scope = "col";
                header.append(th);
            }
            const body = table.createTBody();
            for (const event of evidence) {
                const row = body.insertRow();
                const id = event.session_id;
                for (const value of [event.timestamp, event.event_type, username(event.username), id]) {
                    row.insertCell().textContent = value ?? "—";
                }
                const action = row.insertCell();
                if (typeof id === "string" && id.length) {
                    action.append(button("Inspect Session", () => onSession(id)));
                } else {
                    action.textContent = "Unavailable";
                }
            }
            wrap.append(table);
            root.append(wrap);
        }
        content.replaceChildren(root);
        back.focus({ preventScroll: true });
    }

    window.ArgusAlert = { loadAlert, correlateEvidence, renderAlert };
})();
