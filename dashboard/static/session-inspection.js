// ========================================
// ARGUS - SSH Session Inspection
// ========================================

window.ArgusSession = (function () {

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


    // 2. Retrieve individual session

    async function loadSession(sessionId, signal) {

        const response = await fetch(
            `/api/investigation/sessions/${encodeURIComponent(sessionId)}`,
            {
                method: "GET",
                cache: "no-store",
                signal: signal
            }
        );

        if (!response.ok) {

            throw new Error(
                `Session request failed: HTTP ${response.status}`
            );
        }

        const session = await response.json();

        if (
            session.session_id !== sessionId ||
            !Array.isArray(session.events) ||
            !Array.isArray(session.usernames)
        ) {

            throw new Error(
                "Invalid session response"
            );
        }

        return session;
    }


    // 3. Session summary cards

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


    // 4. Session event timeline

    function createTimeline(events) {

        const timeline = createElement(
            "div",
            "session-timeline"
        );

        const eventNames = {
            connection_received: "Connection Received",
            authentication_failed: "Authentication Failed",
            connection_error: "Connection Error",
            connection_closed: "Connection Closed"
        };

        events.forEach(function (event) {

            const item = createElement(
                "article",
                "session-timeline-item"
            );

            const marker = createElement(
                "span",
                "session-timeline-marker"
            );

            if (Object.hasOwn(eventNames, event.event_type)) {

                marker.classList.add(
                    `event-${event.event_type}`
                );
            }

            const details = createElement(
                "div",
                "session-timeline-details"
            );

            const name = Object.hasOwn(
                eventNames,
                event.event_type
            )
                ? eventNames[event.event_type]
                : event.event_type;

            details.appendChild(
                createElement(
                    "h4",
                    "session-event-name",
                    name
                )
            );

            details.appendChild(
                createElement(
                    "p",
                    "session-event-time",
                    event.timestamp
                )
            );

            if (event.event_type === "authentication_failed") {

                details.appendChild(
                    createElement(
                        "p",
                        "session-event-description",
                        `Username: ${event.username === ""
                            ? "(empty username)"
                            : event.username ?? "—"}`
                    )
                );
            }

            if (event.event_type === "connection_error") {

                details.appendChild(
                    createElement(
                        "p",
                        "session-event-description",
                        `Error: ${event.error_type ?? "Unknown"}`
                    )
                );
            }

            item.appendChild(marker);
            item.appendChild(details);

            timeline.appendChild(item);
        });

        return timeline;
    }


    // 5. Render complete session investigation

    function renderSession(
        session,
        container,
        onBack,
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

        const status = createElement(
            "span",
            "session-status",
            session.status
        );

        if (session.status === "closed") {

            status.classList.add("session-closed");

        } else {

            status.classList.add("session-incomplete");
        }

        toolbar.appendChild(backButton);
        toolbar.appendChild(status);

        container.appendChild(toolbar);


        const identity = createElement(
            "div",
            "session-identity"
        );

        identity.appendChild(
            createElement(
                "span",
                "session-summary-label",
                "Session ID"
            )
        );

        identity.appendChild(
            createElement(
                "p",
                "session-id-value",
                session.session_id
            )
        );

        container.appendChild(identity);


        const summary = createElement(
            "div",
            "session-summary-grid"
        );

        const fields = [

            ["Source IP", session.source_ip],

            ["Source Port", session.source_port],

            [
                "Observed Duration",
                `${session.observed_duration_seconds} s`
            ],

            ["Total Events", session.total_events],

            [
                "Authentication Failures",
                session.failed_authentications
            ],

            [
                "Connection Errors",
                session.connection_errors
            ],

            ["First Observed", session.start_time],

            ["Last Observed", session.last_event_time]
        ];

        fields.forEach(function (field) {

            summary.appendChild(
                createSummaryCard(field[0], field[1])
            );
        });

        container.appendChild(summary);


        const usernamePanel = createElement(
            "div",
            "session-username-panel"
        );

        usernamePanel.appendChild(
            createElement(
                "h3",
                "session-section-title",
                "Targeted Usernames"
            )
        );

        if (session.usernames.length === 0) {

            usernamePanel.appendChild(
                createElement(
                    "p",
                    "session-event-description",
                    "No authentication attempts recorded."
                )
            );

        } else {

            const usernameList = createElement(
                "div",
                "session-username-list"
            );

            session.usernames.forEach(function (username) {

                usernameList.appendChild(
                    createElement(
                        "span",
                        "session-username-chip",
                        username === ""
                            ? "(empty username)"
                            : username
                    )
                );
            });

            usernamePanel.appendChild(usernameList);
        }

        container.appendChild(usernamePanel);


        container.appendChild(
            createElement(
                "h3",
                "session-section-title",
                "Session Event History"
            )
        );

        container.appendChild(
            createTimeline(session.events)
        );

        backButton.focus();
    }


    // 6. Public module interface

    return {
        loadSession,
        renderSession
    };

})();