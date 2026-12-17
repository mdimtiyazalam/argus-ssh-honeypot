
// ========================================
// ARGUS - Source IP Investigation
// ========================================

window.ArgusSource = (function () {

    // 1. Safe element creation

    function createElement(tag, className, value) {

        const element = document.createElement(tag);

        if (className) {
            element.className = className;
        }

        if (value !== undefined && value !== null) {
            element.textContent = String(value);
        }

        return element;
    }


    // 2. Retrieve source investigation data

    async function loadSource(sourceIp, signal) {

        const response = await fetch(
            `/api/investigation/sources/${encodeURIComponent(sourceIp)}`,
            {
                method: "GET",
                cache: "no-store",
                signal: signal
            }
        );

        if (!response.ok) {

            throw new Error(
                `Source request failed: HTTP ${response.status}`
            );
        }

        const data = await response.json();

        if (
            !data.summary ||
            data.summary.source_ip !== sourceIp ||
            !Array.isArray(data.sessions) ||
            !Array.isArray(data.authentication_records) ||
            !Array.isArray(data.alerts)
        ) {

            throw new Error(
                "Invalid source investigation response"
            );
        }

        return data;
    }


    // 3. Summary card creation

    function createSummaryCard(label, value) {

        const card = createElement(
            "div",
            "session-summary-card"
        );

        card.appendChild(
            createElement(
                "span",
                "session-summary-label",
                label
            )
        );

        card.appendChild(
            createElement(
                "strong",
                "session-summary-value",
                value ?? "—"
            )
        );

        return card;
    }


    // 4. Source identity and statistics

    function createSourceSummary(summary) {

        const section = createElement(
            "section",
            "source-detail-summary"
        );

        const identity = createElement(
            "div",
            "source-detail-identity"
        );

        identity.appendChild(
            createElement(
                "span",
                "session-summary-label",
                "Source IP Address"
            )
        );

        identity.appendChild(
            createElement(
                "h3",
                "source-detail-address",
                summary.source_ip
            )
        );

        identity.appendChild(
            createElement(
                "p",
                "session-event-description",
                "Recorded source activity"
            )
        );

        section.appendChild(identity);

        const grid = createElement(
            "div",
            "session-summary-grid"
        );

        const fields = [

            ["Total Connections", summary.total_connections],

            [
                "Authentication Failures",
                summary.failed_authentications
            ],

            ["Detection Alerts", summary.total_alerts],

            ["Total Events", summary.total_events],

            ["Connection Errors", summary.connection_errors],

            ["Closed Connections", summary.closed_connections],

            ["Unique Usernames", summary.unique_usernames],

            ["First Observed", summary.first_seen],

            ["Last Observed", summary.last_seen]
        ];

        fields.forEach(function (field) {

            grid.appendChild(
                createSummaryCard(field[0], field[1])
            );
        });

        section.appendChild(grid);

        return section;
    }


    // 5. Targeted username distribution

    function createUsernameDistribution(summary) {

        const panel = createElement(
            "section",
            "source-detail-panel"
        );

        panel.appendChild(
            createElement(
                "h3",
                "session-section-title",
                "Targeted Usernames"
            )
        );

        const usernames = Object.entries(
            summary.targeted_usernames || {}
        );

        usernames.sort(function (a, b) {

            return b[1] - a[1];
        });

        if (usernames.length === 0) {

            panel.appendChild(
                createElement(
                    "p",
                    "session-event-description",
                    "No authentication attempts recorded."
                )
            );

            return panel;
        }

        usernames.forEach(function ([username, count]) {

            const percentage =
                summary.failed_authentications > 0
                    ? count / summary.failed_authentications * 100
                    : 0;

            const item = createElement(
                "div",
                "source-distribution-item"
            );

            const header = createElement(
                "div",
                "source-distribution-header"
            );

            header.appendChild(
                createElement(
                    "strong",
                    "source-distribution-label",
                    username === ""
                        ? "(empty username)"
                        : username
                )
            );

            header.appendChild(
                createElement(
                    "span",
                    "source-distribution-count",
                    `${count} attempts`
                )
            );

            const track = createElement(
                "div",
                "source-distribution-track"
            );

            const fill = createElement(
                "div",
                "source-distribution-fill"
            );

            fill.style.width =
                `${Math.min(100, Math.max(0, percentage))}%`;

            if (username === "root") {

                fill.classList.add(
                    "source-privileged-user"
                );
            }

            track.appendChild(fill);

            item.appendChild(header);
            item.appendChild(track);

            item.appendChild(
                createElement(
                    "span",
                    "source-distribution-percentage",
                    `${percentage.toFixed(1)}% of failed authentications`
                )
            );

            panel.appendChild(item);
        });

        return panel;
    }


    // 6. Alert severity distribution

    function createSeverityDistribution(summary) {

        const panel = createElement(
            "section",
            "source-detail-panel"
        );

        panel.appendChild(
            createElement(
                "h3",
                "session-section-title",
                "Associated Alert Severity"
            )
        );

        const distribution =
            summary.severity_distribution || {};

        const levels = [
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW"
        ];

        levels.forEach(function (level) {

            const count = distribution[level] ?? 0;

            const percentage =
                summary.total_alerts > 0
                    ? count / summary.total_alerts * 100
                    : 0;

            const item = createElement(
                "div",
                "source-severity-row"
            );

            const badge = createElement(
                "span",
                `severity-badge severity-${level.toLowerCase()}`,
                level
            );

            item.appendChild(badge);

            item.appendChild(
                createElement(
                    "strong",
                    "source-severity-count",
                    count
                )
            );

            item.appendChild(
                createElement(
                    "span",
                    "source-distribution-percentage",
                    `${percentage.toFixed(1)}%`
                )
            );

            panel.appendChild(item);
        });

        return panel;
    }


    // 7. Reusable associated records table

    function createRecordsTable(
        heading,
        records,
        columns,
        actionLabel,
        onAction
    ) {

        const section = createElement(
            "section",
            "source-associated-section"
        );

        section.appendChild(
            createElement(
                "h3",
                "session-section-title",
                `${heading} (${records.length})`
            )
        );

        if (records.length === 0) {

            section.appendChild(
                createElement(
                    "p",
                    "empty-state",
                    "No associated records found."
                )
            );

            return section;
        }

        const wrapper = createElement(
            "div",
            "table-container investigation-table-container"
        );

        const table = createElement(
            "table",
            "alerts-table investigation-table"
        );

        table.setAttribute("aria-label", heading);

        const thead = document.createElement("thead");
        const headerRow = document.createElement("tr");

        columns.forEach(function ([key, label]) {

            const th = createElement(
                "th",
                "",
                label
            );

            th.scope = "col";

            headerRow.appendChild(th);
        });

        if (onAction) {

            const th = createElement(
                "th",
                "",
                "Action"
            );

            th.scope = "col";

            headerRow.appendChild(th);
        }

        thead.appendChild(headerRow);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");

        records.forEach(function (record) {

            const row = document.createElement("tr");

            columns.forEach(function ([key, label]) {

                const cell = document.createElement("td");

                let value = record[key] ?? "—";

                if (key === "username" && value === "") {

                    value = "(empty username)";
                }

                if (Array.isArray(value)) {

                    value = value.join(", ");
                }

                if (key === "severity") {

                    const badge = createElement(
                        "span",
                        "severity-badge",
                        value
                    );

                    const allowed = [
                        "CRITICAL",
                        "HIGH",
                        "MEDIUM",
                        "LOW"
                    ];

                    if (allowed.includes(value)) {

                        badge.classList.add(
                            `severity-${value.toLowerCase()}`
                        );
                    }

                    cell.appendChild(badge);

                } else {

                    cell.textContent = String(value);
                }

                row.appendChild(cell);
            });

            if (onAction) {

                const cell = document.createElement("td");

                if (
                    typeof record.session_id === "string" &&
                    record.session_id.length > 0
                ) {

                    const button = createElement(
                        "button",
                        "investigation-action",
                        actionLabel
                    );

                    button.type = "button";

                    button.addEventListener(
                        "click",
                        function () {

                            onAction(record);
                        }
                    );

                    cell.appendChild(button);

                } else {

                    cell.textContent = "Unavailable";
                }

                row.appendChild(cell);
            }

            tbody.appendChild(row);
        });

        table.appendChild(tbody);
        wrapper.appendChild(table);
        section.appendChild(wrapper);

        return section;
    }


    // 8. Render complete source investigation

    function renderSource(
        data,
        container,
        onBack,
        onInspectSession,
        backLabel = "← Back to Records"
    ) {

        container.replaceChildren();

        const toolbar = createElement(
            "div",
            "session-toolbar"
        );

        const backButton = createElement(
            "button",
            "investigation-action",
            backLabel
        );

        backButton.type = "button";

        backButton.addEventListener(
            "click",
            onBack
        );

        toolbar.appendChild(backButton);
        container.appendChild(toolbar);

        container.appendChild(
            createSourceSummary(data.summary)
        );

        container.appendChild(
            createUsernameDistribution(data.summary)
        );

        container.appendChild(
            createSeverityDistribution(data.summary)
        );


        // Associated SSH sessions

        container.appendChild(
            createRecordsTable(
                "Associated SSH Sessions",
                data.sessions,
                [
                    ["start_time", "First Observed (UTC)"],
                    ["source_port", "Port"],
                    ["failed_authentications", "Failures"],
                    ["status", "Status"]
                ],
                "Inspect Session",
                function (record) {

                    onInspectSession(record.session_id);
                }
            )
        );


        // Associated authentication attempts

        container.appendChild(
            createRecordsTable(
                "Authentication Records",
                data.authentication_records,
                [
                    ["timestamp", "Timestamp (UTC)"],
                    ["username", "Username"],
                    ["authentication_method", "Method"],
                    ["result", "Result"]
                ],
                "Inspect Session",
                function (record) {

                    onInspectSession(record.session_id);
                }
            )
        );


        // Associated detection alerts

        container.appendChild(
            createRecordsTable(
                "Associated Detection Alerts",
                data.alerts,
                [
                    ["timestamp", "Timestamp (UTC)"],
                    ["rule_id", "Rule"],
                    ["severity", "Severity"],
                    ["event_count", "Events"]
                ]
            )
        );

        backButton.focus();
    }


    // 9. Public module interface

    return {
        loadSource,
        renderSource
    };

})();
