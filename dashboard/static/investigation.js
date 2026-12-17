document.addEventListener("DOMContentLoaded", function () {

    // 1. Investigation configurations

    const configurations = {

        connections: {
            title: "Connection Investigation",
            columns: [
                ["timestamp", "Timestamp (UTC)"],
                ["source_ip", "Source IP"],
                ["source_port", "Source Port"],
                ["session_id", "Session ID"]
            ]
        },

        authentications: {
            title: "Authentication Investigation",
            columns: [
                ["timestamp", "Timestamp (UTC)"],
                ["source_ip", "Source IP"],
                ["username", "Username"],
                ["authentication_method", "Method"],
                ["result", "Result"]
            ]
        },

        alerts: {
            title: "Threat Alert Investigation",
            columns: [
                ["timestamp", "Timestamp (UTC)"],
                ["rule_id", "Rule"],
                ["severity", "Severity"],
                ["source_ip", "Source IP"],
                ["event_count", "Events"],
                ["window_seconds", "Window (s)"]
            ]
        },

        sources: {
            title: "Source IP Investigation",
            columns: [
                ["source_ip", "Source IP"],
                ["total_connections", "Connections"],
                ["failed_authentications", "Failures"],
                ["total_alerts", "Alerts"],
                ["unique_usernames", "Usernames"]
            ]
        },

        events: {
            title: "Security Event Investigation",
            columns: [
                ["timestamp", "Timestamp (UTC)"],
                ["event_type", "Event Type"],
                ["source_ip", "Source IP"],
                ["source_port", "Source Port"]
            ]
        },

        errors: {
            title: "Connection Error Investigation",
            columns: [
                ["timestamp", "Timestamp (UTC)"],
                ["source_ip", "Source IP"],
                ["source_port", "Source Port"],
                ["error_type", "Error Type"]
            ]
        },

        closures: {
            title: "Closed Connection Investigation",
            columns: [
                ["timestamp", "Timestamp (UTC)"],
                ["source_ip", "Source IP"],
                ["source_port", "Source Port"],
                ["session_id", "Session ID"]
            ]
        }
    };


    // 2. Drawer structure

    const drawer = document.createElement("dialog");

    drawer.id = "investigation-drawer";
    drawer.className = "investigation-drawer";

    drawer.setAttribute(
        "aria-labelledby",
        "investigation-title"
    );

    drawer.innerHTML = `
        <div class="investigation-header">

            <div>
                <span class="investigation-eyebrow">
                    ARGUS / INVESTIGATION
                </span>

                <h2 id="investigation-title">
                    Security Investigation
                </h2>

                <p id="investigation-subtitle">
                    Recorded security activity
                </p>
            </div>

            <button
                type="button"
                id="investigation-close"
                class="investigation-close"
                aria-label="Close investigation"
            >
                &times;
            </button>

        </div>

        <div
            id="investigation-content"
            class="investigation-content"
            aria-live="polite"
        ></div>
    `;

    document.body.appendChild(drawer);

    const title = document.getElementById(
        "investigation-title"
    );

    const subtitle = document.getElementById(
        "investigation-subtitle"
    );

    const content = document.getElementById(
        "investigation-content"
    );

    const closeButton = document.getElementById(
        "investigation-close"
    );

    let activeRequest = null;


    // 3. Filter state management

    const filterStates = new Map();

    function getFilterState(category) {

        if (!filterStates.has(category)) {

            filterStates.set(category, {
                search: "",
                severity: "",
                rule: ""
            });
        }

        return filterStates.get(category);
    }

    function resetFilterState(category) {

        const state = getFilterState(category);

        state.search = "";
        state.severity = "";
        state.rule = "";
    }


    // 4. Request management

    function cancelRequest() {

        if (activeRequest) {
            activeRequest.abort();
            activeRequest = null;
        }
    }

    function startRequest() {

        cancelRequest();

        const controller = new AbortController();

        activeRequest = controller;

        content.setAttribute("aria-busy", "true");

        return controller;
    }

    function isCurrentRequest(controller) {

        return (
            drawer.open &&
            activeRequest === controller &&
            !controller.signal.aborted
        );
    }

    function finishRequest(controller) {

        if (activeRequest === controller) {

            activeRequest = null;

            content.removeAttribute("aria-busy");
        }
    }


    // 5. Safe value formatting

    function formatValue(key, value) {

        if (value === null || value === undefined) {
            return "—";
        }

        if (key === "timestamp") {

            const date = new Date(value);

            if (!Number.isNaN(date.getTime())) {

                return date.toISOString()
                    .replace("T", " ")
                    .replace("Z", "");
            }
        }

        if (key === "username" && value === "") {
            return "(empty username)";
        }

        if (Array.isArray(value)) {
            return value.join(", ");
        }

        return String(value);
    }


    // 6. Safe element and action button creation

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

    function createActionButton(label, callback) {

        const button = document.createElement("button");

        button.type = "button";
        button.className = "investigation-action";
        button.textContent = label;

        button.addEventListener("click", callback);

        return button;
    }


    // 7. Reusable error display

    function renderError(message, onBack) {

        content.replaceChildren();

        const paragraph = document.createElement("p");

        paragraph.className = "empty-state";
        paragraph.textContent = message;

        content.appendChild(paragraph);

        if (typeof onBack === "function") {

            const backButton = createActionButton(
                "Back",
                onBack
            );

            content.appendChild(backButton);

            backButton.focus();
        }
    }


    // 8. Search and filtering logic

    function normalizeSearchValue(value) {

        return String(value ?? "")
            .trim()
            .toLowerCase();
    }

    function filterRecords(records, configuration, category) {

        const state = getFilterState(category);

        const query = normalizeSearchValue(
            state.search
        );

        const selectedSeverity = normalizeSearchValue(
            state.severity
        );

        const selectedRule = normalizeSearchValue(
            state.rule
        );

        const searchableKeys = new Set(
            configuration.columns.map(function (column) {

                return column[0];
            })
        );

        searchableKeys.add("session_id");
        searchableKeys.add("source_ip");
        searchableKeys.add("username");

        return records.filter(function (record) {

            const matchesSearch =
                query === "" ||

                Array.from(searchableKeys).some(
                    function (key) {

                        const rawValue =
                            normalizeSearchValue(
                                record[key]
                            );

                        const formattedValue =
                            normalizeSearchValue(
                                formatValue(
                                    key,
                                    record[key]
                                )
                            );

                        return (
                            rawValue.includes(query) ||
                            formattedValue.includes(query)
                        );
                    }
                );

            const matchesSeverity =
                category !== "alerts" ||
                selectedSeverity === "" ||

                normalizeSearchValue(
                    record.severity
                ) === selectedSeverity;

            const matchesRule =
                category !== "alerts" ||
                selectedRule === "" ||

                normalizeSearchValue(
                    record.rule_id
                ) === selectedRule;

            return (
                matchesSearch &&
                matchesSeverity &&
                matchesRule
            );
        });
    }


    // 9. Filter option generation

    function getUniqueValues(records, key) {

        const values = records
            .map(function (record) {

                return record[key];
            })
            .filter(function (value) {

                return (
                    typeof value === "string" &&
                    value.trim() !== ""
                );
            });

        return Array.from(
            new Set(values)
        ).sort();
    }

    function createFilterSelect(
        id,
        labelText,
        defaultText,
        options
    ) {

        const group = createElement(
            "div",
            "investigation-filter-group"
        );

        const label = createElement(
            "label",
            "investigation-filter-label",
            labelText
        );

        label.htmlFor = id;

        const select = createElement(
            "select",
            "investigation-filter-select"
        );

        select.id = id;

        const defaultOption = createElement(
            "option",
            "",
            defaultText
        );

        defaultOption.value = "";

        select.appendChild(defaultOption);

        options.forEach(function (value) {

            const option = createElement(
                "option",
                "",
                value
            );

            option.value = value;

            select.appendChild(option);
        });

        group.appendChild(label);
        group.appendChild(select);

        return {
            group: group,
            select: select
        };
    }


    // 10. Search and filter interface

    function renderFilterInterface(
        records,
        configuration,
        category
    ) {

        content.replaceChildren();

        const state = getFilterState(category);

        const panel = createElement(
            "div",
            "investigation-filters"
        );

        const controls = createElement(
            "div",
            "investigation-filter-controls"
        );

        const searchGroup = createElement(
            "div",
            "investigation-filter-group investigation-search-group"
        );

        const searchLabel = createElement(
            "label",
            "investigation-filter-label",
            "Search Records"
        );

        searchLabel.htmlFor =
            "investigation-search-input";

        const searchInput = createElement(
            "input",
            "investigation-search"
        );

        searchInput.type = "search";

        searchInput.id =
            "investigation-search-input";

        searchInput.placeholder =
            "Search IP, username, session ID...";

        searchInput.autocomplete = "off";

        searchInput.spellcheck = false;

        searchInput.value = state.search;

        searchGroup.appendChild(searchLabel);
        searchGroup.appendChild(searchInput);

        controls.appendChild(searchGroup);

        let severitySelect = null;
        let ruleSelect = null;


        // Alert-specific filters

        if (category === "alerts") {

            const severityFilter = createFilterSelect(
                "investigation-severity-filter",
                "Severity",
                "All Severities",
                [
                    "CRITICAL",
                    "HIGH",
                    "MEDIUM",
                    "LOW"
                ]
            );

            severitySelect = severityFilter.select;

            severitySelect.value = state.severity;

            state.severity = severitySelect.value;

            controls.appendChild(
                severityFilter.group
            );

            const ruleOptions = getUniqueValues(
                records,
                "rule_id"
            );

            const ruleFilter = createFilterSelect(
                "investigation-rule-filter",
                "Detection Rule",
                "All Rules",
                ruleOptions
            );

            ruleSelect = ruleFilter.select;

            ruleSelect.value = state.rule;

            state.rule = ruleSelect.value;

            controls.appendChild(
                ruleFilter.group
            );
        }


        // Filter summary

        const summary = createElement(
            "div",
            "investigation-filter-summary"
        );

        const counter = createElement(
            "span",
            "investigation-record-count"
        );

        counter.setAttribute(
            "role",
            "status"
        );

        const resetButton = createActionButton(
            "Reset Filters",
            function () {

                resetFilterState(category);

                searchInput.value = "";

                if (severitySelect) {
                    severitySelect.value = "";
                }

                if (ruleSelect) {
                    ruleSelect.value = "";
                }

                updateResults();

                searchInput.focus();
            }
        );

        resetButton.classList.add(
            "investigation-reset"
        );

        summary.appendChild(counter);
        summary.appendChild(resetButton);

        panel.appendChild(controls);
        panel.appendChild(summary);


        // Separate results container

        const resultsContainer = createElement(
            "div",
            "investigation-results"
        );

        content.appendChild(panel);
        content.appendChild(resultsContainer);


        // Update only the results

        function updateResults() {

            const filteredRecords = filterRecords(
                records,
                configuration,
                category
            );

            counter.replaceChildren();

            counter.appendChild(
                document.createTextNode("Showing ")
            );

            counter.appendChild(
                createElement(
                    "strong",
                    "",
                    filteredRecords.length
                )
            );

            counter.appendChild(
                document.createTextNode(
                    ` of ${records.length} records`
                )
            );

            resetButton.disabled = (
                state.search === "" &&
                state.severity === "" &&
                state.rule === ""
            );

            renderRecords(
                filteredRecords,
                configuration,
                category,
                resultsContainer,
                records.length
            );
        }


        // Real-time search listener

        searchInput.addEventListener(
            "input",
            function () {

                state.search = searchInput.value;

                updateResults();
            }
        );


        // Severity filter listener

        if (severitySelect) {

            severitySelect.addEventListener(
                "change",
                function () {

                    state.severity =
                        severitySelect.value;

                    updateResults();
                }
            );
        }


        // Detection rule filter listener

        if (ruleSelect) {

            ruleSelect.addEventListener(
                "change",
                function () {

                    state.rule = ruleSelect.value;

                    updateResults();
                }
            );
        }

        updateResults();

        content.scrollTop = 0;
    }


    // 11. Dynamic table rendering

    function renderRecords(
        records,
        configuration,
        category,
        container,
        totalRecords
    ) {

        container.replaceChildren();

        if (records.length === 0) {

            const emptyState = createElement(
                "div",
                "investigation-no-results"
            );

            const heading = createElement(
                "h3",
                "",
                totalRecords === 0
                    ? "No Security Records"
                    : "No Matching Records"
            );

            const message = createElement(
                "p",
                "",
                totalRecords === 0
                    ? "No security activity has been recorded for this category."
                    : "Try a different search term or reset the active filters."
            );

            emptyState.appendChild(heading);
            emptyState.appendChild(message);

            container.appendChild(emptyState);

            return;
        }

        const sessionCategories = [
            "connections",
            "authentications",
            "events",
            "errors",
            "closures"
        ];

        const showSessionActions =
            sessionCategories.includes(category);

        const showSourceActions =
            category === "sources";

        const showActions =
            showSessionActions ||
            showSourceActions ||
            category === "alerts";

        const wrapper = document.createElement("div");

        wrapper.className =
            "table-container investigation-table-container";

        const table = document.createElement("table");

        table.className =
            "alerts-table investigation-table";

        table.setAttribute(
            "aria-label",
            configuration.title
        );

        const thead = document.createElement("thead");
        const headerRow = document.createElement("tr");

        configuration.columns.forEach(function (column) {

            const th = document.createElement("th");

            th.scope = "col";
            th.textContent = column[1];

            headerRow.appendChild(th);
        });

        if (showActions) {

            const th = document.createElement("th");

            th.scope = "col";
            th.textContent = "Action";

            headerRow.appendChild(th);
        }

        thead.appendChild(headerRow);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");

        records.forEach(function (record) {

            const row = document.createElement("tr");

            configuration.columns.forEach(function (column) {

                const key = column[0];

                const cell = document.createElement("td");

                const value = formatValue(
                    key,
                    record[key]
                );

                if (key === "severity") {

                    const badge = document.createElement(
                        "span"
                    );

                    const allowedSeverities = [
                        "CRITICAL",
                        "HIGH",
                        "MEDIUM",
                        "LOW"
                    ];

                    badge.className = "severity-badge";

                    if (allowedSeverities.includes(value)) {

                        badge.classList.add(
                            `severity-${value.toLowerCase()}`
                        );
                    }

                    badge.textContent = value;

                    cell.appendChild(badge);

                } else {

                    cell.textContent = value;
                }

                row.appendChild(cell);
            });


            // Session, source and alert inspection actions

            if (showActions) {

                const actionCell =
                    document.createElement("td");

                if (
                    showSessionActions &&
                    typeof record.session_id === "string" &&
                    record.session_id.length > 0
                ) {

                    actionCell.appendChild(
                        createActionButton(
                            "Inspect Session",
                            function () {

                                openSession(
                                    record.session_id,
                                    function () {

                                        openInvestigation(category);
                                    }
                                );
                            }
                        )
                    );

                } else if (
                    showSourceActions &&
                    typeof record.source_ip === "string" &&
                    record.source_ip.length > 0
                ) {

                    actionCell.appendChild(
                        createActionButton(
                            "Inspect Source",
                            function () {

                                openSource(
                                    record.source_ip,
                                    function () {

                                        openInvestigation(category);
                                    }
                                );
                            }
                        )
                    );

                } else if (
                    category === "alerts" &&
                    record.source_ip &&
                    record.rule_id
                ) {

                    actionCell.appendChild(
                        createActionButton(
                            "Inspect Alert",
                            function () {

                                openAlert(
                                    record,
                                    function () {

                                        openInvestigation("alerts");
                                    }
                                );
                            }
                        )
                    );

                } else {

                    actionCell.textContent = "Unavailable";
                }

                row.appendChild(actionCell);
            }

            tbody.appendChild(row);
        });

        table.appendChild(tbody);
        wrapper.appendChild(table);

        container.appendChild(wrapper);
    }


    // 12. Retrieve investigation records

    async function openInvestigation(category) {

        if (!Object.hasOwn(configurations, category)) {
            return;
        }

        const configuration = configurations[category];

        const controller = startRequest();

        title.textContent = configuration.title;

        subtitle.textContent =
            "Retrieving recorded security activity...";

        content.textContent = "Loading records...";

        if (!drawer.open) {
            drawer.showModal();
        }

        try {

            const response = await fetch(
                `/api/investigation/${encodeURIComponent(category)}`,
                {
                    method: "GET",
                    cache: "no-store",
                    signal: controller.signal
                }
            );

            if (!response.ok) {

                throw new Error(
                    `HTTP ${response.status}`
                );
            }

            const data = await response.json();

            if (
                !Array.isArray(data.records) ||
                data.category !== category ||
                data.count !== data.records.length
            ) {

                throw new Error(
                    "Invalid investigation response"
                );
            }

            if (!isCurrentRequest(controller)) {
                return;
            }

            subtitle.textContent =
                `${data.records.length} recorded security records`;

            renderFilterInterface(
                data.records,
                configuration,
                category
            );

        } catch (error) {

            if (!isCurrentRequest(controller)) {
                return;
            }

            console.error(
                "Investigation request failed:",
                error
            );

            subtitle.textContent =
                "Unable to retrieve records";

            renderError(
                "Investigation data could not be loaded.",
                function () {

                    openInvestigation(category);
                }
            );

            const retryButton = content.querySelector(
                ".investigation-action"
            );

            if (retryButton) {
                retryButton.textContent = "Retry";
            }

        } finally {

            finishRequest(controller);
        }
    }


    // 13. Individual session investigation

    async function openSession(
        sessionId,
        onBack,
        backLabel = "← Back to Records"
    ) {

        const controller = startRequest();

        title.textContent = "SSH Session Details";

        subtitle.textContent =
            "Retrieving reconstructed session history...";

        content.textContent = "Loading session...";

        try {

            if (!window.ArgusSession) {

                throw new Error(
                    "Session inspection module unavailable"
                );
            }

            const session = await window.ArgusSession.loadSession(
                sessionId,
                controller.signal
            );

            if (!isCurrentRequest(controller)) {
                return;
            }

            subtitle.textContent =
                "Recorded SSH session activity";

            window.ArgusSession.renderSession(
                session,
                content,
                onBack,
                backLabel
            );

            content.scrollTop = 0;

        } catch (error) {

            if (!isCurrentRequest(controller)) {
                return;
            }

            console.error(
                "Session investigation failed:",
                error
            );

            subtitle.textContent =
                "Unable to retrieve session";

            renderError(
                "Session details could not be loaded.",
                onBack
            );

        } finally {

            finishRequest(controller);
        }
    }


    // 14. Source IP investigation

    async function openSource(
        sourceIp,
        onBack,
        backLabel = "← Back to Records"
    ) {

        const controller = startRequest();

        title.textContent = "Source IP Investigation";

        subtitle.textContent =
            "Retrieving associated security activity...";

        content.textContent =
            "Loading source investigation...";

        try {

            if (!window.ArgusSource) {

                throw new Error(
                    "Source inspection module unavailable"
                );
            }

            const data = await window.ArgusSource.loadSource(
                sourceIp,
                controller.signal
            );

            if (!isCurrentRequest(controller)) {
                return;
            }

            subtitle.textContent =
                "Recorded activity across SSH sessions";

            window.ArgusSource.renderSource(
                data,
                content,
                onBack,

                function (sessionId) {

                    openSession(
                        sessionId,

                        function () {

                            openSource(sourceIp, onBack, backLabel);
                        },

                        "← Back to Source IP"
                    );
                },
                backLabel
            );

            content.scrollTop = 0;

        } catch (error) {

            if (!isCurrentRequest(controller)) {
                return;
            }

            console.error(
                "Source investigation failed:",
                error
            );

            subtitle.textContent =
                "Unable to retrieve source activity";

            renderError(
                "Source investigation could not be loaded.",
                onBack
            );

        } finally {

            finishRequest(controller);
        }
    }


    // 15. Threat alert investigation

    async function openAlert(record, onBack) {

        const controller = startRequest();

        title.textContent = "Threat Alert Details";

        subtitle.textContent =
            "Correlating source activity...";

        content.textContent =
            "Loading alert evidence...";

        try {

            if (!window.ArgusAlert) {

                throw new Error(
                    "Alert inspection module unavailable"
                );
            }

            const result = await window.ArgusAlert.loadAlert(
                record,
                controller.signal
            );

            if (!isCurrentRequest(controller)) {
                return;
            }

            const returnToAlert = () =>
                openAlert(record, onBack);

            subtitle.textContent =
                record.rule_id + " · " + record.source_ip;

            window.ArgusAlert.renderAlert(
                result,
                content,
                onBack,

                function (sessionId) {

                    openSession(
                        sessionId,
                        returnToAlert,
                        "← Back to Alert"
                    );
                },

                function () {

                    openSource(
                        record.source_ip,
                        returnToAlert,
                        "← Back to Alert"
                    );
                },

                createActionButton
            );

            content.scrollTop = 0;

        } catch (error) {

            if (!isCurrentRequest(controller)) {
                return;
            }

            console.error(
                "Alert investigation failed:",
                error
            );

            subtitle.textContent =
                "Evidence unavailable";

            renderError(
                "Alert details could not be loaded.",
                onBack
            );

            content.appendChild(
                createActionButton(
                    "Retry",
                    function () {

                        openAlert(record, onBack);
                    }
                )
            );

        } finally {

            finishRequest(controller);
        }
    }


    // 16. Drawer closing and cleanup

    function closeInvestigation() {

        cancelRequest();

        if (drawer.open) {
            drawer.close();
        }
    }

    closeButton.addEventListener(
        "click",
        closeInvestigation
    );

    drawer.addEventListener("close", function () {

        if (drawer.open) {
            return;
        }

        cancelRequest();

        content.removeAttribute("aria-busy");

        filterStates.clear();
    });

    drawer.addEventListener("click", function (event) {

        if (event.target !== drawer) {
            return;
        }

        const bounds = drawer.getBoundingClientRect();

        const outside =
            event.clientX < bounds.left ||
            event.clientX > bounds.right ||
            event.clientY < bounds.top ||
            event.clientY > bounds.bottom;

        if (outside) {
            closeInvestigation();
        }
    });


    // 17. Interactive metric cards

    const metricCards = document.querySelectorAll(
        "[data-investigation]"
    );

    metricCards.forEach(function (card) {

        const category = card.dataset.investigation;

        if (!Object.hasOwn(configurations, category)) {
            return;
        }

        const label = card.querySelector(
            ".metric-label, .secondary-label"
        );

        if (!label) {
            return;
        }

        const name = label.textContent.trim();

        card.classList.add("investigation-trigger");

        card.setAttribute("role", "button");
        card.setAttribute("tabindex", "0");
        card.setAttribute("aria-haspopup", "dialog");

        card.setAttribute(
            "aria-label",
            `Investigate ${name}`
        );

        card.addEventListener("click", function () {

            openInvestigation(category);
        });

        card.addEventListener("keydown", function (event) {

            if (
                event.key === "Enter" ||
                event.key === " "
            ) {

                event.preventDefault();

                openInvestigation(category);
            }
        });
    });

});