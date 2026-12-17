document.addEventListener("DOMContentLoaded", function () {

    // 1. Format Recent Alerts timestamps

    function formatUtcTimestamp(value) {

        const date = new Date(value);

        if (Number.isNaN(date.getTime())) {
            return null;
        }

        return date.toISOString()
            .replace("T", " ")
            .replace("Z", "");
    }

    const timestampCells = document.querySelectorAll(
        "#alerts .alert-timestamp"
    );

    timestampCells.forEach(function (cell) {

        const originalTimestamp = cell.textContent.trim();

        const formattedTimestamp = formatUtcTimestamp(
            originalTimestamp
        );

        if (formattedTimestamp === null) {
            return;
        }

        cell.title = originalTimestamp;

        cell.textContent = formattedTimestamp;
    });

    const timestampHeading = document.querySelector(
        "#alerts thead th:first-child"
    );

    if (timestampHeading) {

        timestampHeading.textContent = "Timestamp (UTC)";
    }


    // 2. Read timeline data from HTML

    const timelineData = document.getElementById("timeline-data");
    const chartContainer = document.getElementById("activity-chart");

    if (!timelineData || !chartContainer) {
        return;
    }

    const timeline = JSON.parse(timelineData.textContent);

    if (timeline.length === 0) {
        chartContainer.textContent = "No activity recorded.";
        return;
    }


    // 3. Define chart dimensions

    const width = 900;
    const height = 320;

    const padding = {
        top: 25,
        right: 30,
        bottom: 50,
        left: 50
    };

    const plotWidth = width - padding.left - padding.right;
    const plotHeight = height - padding.top - padding.bottom;


    // 4. Calculate dynamic Y-axis scaling

    const maxValue = timeline.reduce(function (highest, record) {
        return Math.max(
            highest,
            record.connections,
            record.failed_authentications,
            record.alerts
        );
    }, 0);

    const yMax = Math.max(4, Math.ceil(maxValue / 4) * 4);


    // 5. Calculate X coordinates

    function getX(index) {

        if (timeline.length === 1) {
            return padding.left + plotWidth / 2;
        }

        return padding.left +
            (index / (timeline.length - 1)) * plotWidth;
    }


    // 6. Calculate Y coordinates

    function getY(value) {

        return padding.top +
            plotHeight - (value / yMax) * plotHeight;
    }


    // 7. Helper function for creating SVG elements

    const svgNamespace = "http://www.w3.org/2000/svg";

    function createSVG(tag, attributes = {}) {

        const element = document.createElementNS(
            svgNamespace,
            tag
        );

        Object.entries(attributes).forEach(function ([key, value]) {
            element.setAttribute(key, value);
        });

        return element;
    }


    // 8. Create the main SVG canvas

    const svg = createSVG("svg", {
        viewBox: `0 0 ${width} ${height}`,
        width: "100%",
        role: "img",
        "aria-label": "Hourly SSH activity timeline in UTC"
    });


    // 9. Create the green gradient

    const defs = createSVG("defs");

    const gradient = createSVG("linearGradient", {
        id: "connections-gradient",
        x1: "0%",
        y1: "0%",
        x2: "0%",
        y2: "100%"
    });

    gradient.appendChild(createSVG("stop", {
        offset: "0%",
        "stop-color": "#2A9D8F",
        "stop-opacity": "0.35"
    }));

    gradient.appendChild(createSVG("stop", {
        offset: "100%",
        "stop-color": "#2A9D8F",
        "stop-opacity": "0"
    }));

    defs.appendChild(gradient);
    svg.appendChild(defs);


    // 10. Draw horizontal grid lines and Y-axis labels

    for (let i = 0; i <= 4; i++) {

        const value = (yMax / 4) * i;
        const y = getY(value);

        const gridLine = createSVG("line", {
            x1: padding.left,
            y1: y,
            x2: width - padding.right,
            y2: y,
            stroke: "#344653",
            "stroke-dasharray": "4 5"
        });

        svg.appendChild(gridLine);

        const label = createSVG("text", {
            x: padding.left - 12,
            y: y + 4,
            fill: "#9CA3AF",
            "font-size": "12",
            "text-anchor": "end"
        });

        label.textContent = value;
        svg.appendChild(label);
    }


    // 11. Draw X-axis time labels

    const labelCount = Math.min(5, timeline.length);

    for (let i = 0; i < labelCount; i++) {

        const index = labelCount === 1
            ? 0
            : Math.round(
                i * (timeline.length - 1) / (labelCount - 1)
            );

        const label = createSVG("text", {
            x: getX(index),
            y: height - 20,
            fill: "#9CA3AF",
            "font-size": "11",
            "text-anchor": "middle"
        });

        label.textContent = timeline[index].hour.slice(5);

        svg.appendChild(label);
    }


    // 12. Define the three activity series

    const series = [
        {
            key: "connections",
            name: "Connections",
            color: "#2A9D8F"
        },
        {
            key: "failed_authentications",
            name: "Authentication Failures",
            color: "#E9C46A"
        },
        {
            key: "alerts",
            name: "Detection Alerts",
            color: "#EF4444"
        }
    ];


    // 13. Draw the connection area gradient

    if (timeline.length > 1) {

        const areaPoints = timeline.map(function (record, index) {
            return `${getX(index)},${getY(record.connections)}`;
        });

        const baseline = getY(0);

        const area = createSVG("polygon", {
            points: [
                `${getX(0)},${baseline}`,
                ...areaPoints,
                `${getX(timeline.length - 1)},${baseline}`
            ].join(" "),
            fill: "url(#connections-gradient)"
        });

        svg.appendChild(area);
    }


    // 14. Draw each activity line

    series.forEach(function (item) {

        const points = timeline.map(function (record, index) {
            return `${getX(index)},${getY(record[item.key])}`;
        });

        const line = createSVG("polyline", {
            points: points.join(" "),
            fill: "none",
            stroke: item.color,
            "stroke-width": "2.5",
            "stroke-linejoin": "round",
            "stroke-linecap": "round"
        });

        svg.appendChild(line);


        // Draw data points and hover information

        timeline.forEach(function (record, index) {

            if (record[item.key] === 0 && timeline.length > 1) {
                return;
            }

            const point = createSVG("circle", {
                cx: getX(index),
                cy: getY(record[item.key]),
                r: "4",
                fill: item.color
            });

            const tooltip = createSVG("title");

            tooltip.textContent =
                `${record.hour} UTC | ` +
                `${item.name}: ${record[item.key]}`;

            point.appendChild(tooltip);
            svg.appendChild(point);
        });

    });


    // 15. Display the completed chart

    chartContainer.replaceChildren(svg);

});