/* ========================================
   ARGUS — Sidebar Navigation
   ======================================== */

document.addEventListener("DOMContentLoaded", function () {

    // 1. Retrieve sidebar navigation links

    const links = Array.from(
        document.querySelectorAll(".sidebar-nav .nav-link")
    );

    if (links.length === 0) {
        return;
    }


    // 2. Map navigation links to dashboard sections

    const sections = links.map(function (link) {

        const sectionId = link.getAttribute("href").slice(1);

        return {
            id: sectionId,
            link: link,
            element: document.getElementById(sectionId)
        };

    }).filter(function (section) {

        return section.element !== null;

    });

    if (sections.length === 0) {
        return;
    }


    // 3. Track navigation state

    let activeSection = null;
    let selectedSection = null;
    let scrollScheduled = false;
    let navigationTimer = null;


    // 4. Update active navigation link

    function setActiveSection(sectionId) {

        if (activeSection === sectionId) {
            return;
        }

        activeSection = sectionId;

        sections.forEach(function (section) {

            const isActive = section.id === sectionId;

            section.link.classList.toggle(
                "active",
                isActive
            );

            if (isActive) {

                section.link.setAttribute(
                    "aria-current",
                    "location"
                );

            } else {

                section.link.removeAttribute(
                    "aria-current"
                );
            }

        });

    }


    // 5. Determine the currently visible section

    function updateActiveSection() {

        if (selectedSection !== null) {
            return;
        }

        const viewportHeight = window.innerHeight;

        const pageBottom =
            window.scrollY + viewportHeight;

        const documentHeight =
            document.documentElement.scrollHeight;


        // Highlight Recent Alerts at the bottom

        if (
            documentHeight > viewportHeight &&
            pageBottom >= documentHeight - 5
        ) {

            setActiveSection(
                sections[sections.length - 1].id
            );

            return;
        }


        // Determine the navigation reference point

        const referencePoint = viewportHeight * 0.25;

        let currentSection = sections[0];

        let closestTop = -Infinity;

        sections.forEach(function (section) {

            const rectangle =
                section.element.getBoundingClientRect();

            if (
                rectangle.top <= referencePoint &&
                rectangle.top > closestTop
            ) {

                closestTop = rectangle.top;

                currentSection = section;
            }

        });


        // Preserve the selected panel in a shared row

        const previousSection = sections.find(
            function (section) {

                return section.id === activeSection;
            }
        );

        if (previousSection) {

            const previousRectangle =
                previousSection.element.getBoundingClientRect();

            const currentRectangle =
                currentSection.element.getBoundingClientRect();

            if (
                Math.abs(
                    previousRectangle.top -
                    currentRectangle.top
                ) < 5 &&
                previousRectangle.bottom > referencePoint
            ) {

                currentSection = previousSection;
            }

        }

        setActiveSection(currentSection.id);

    }


    // 6. Schedule scroll updates efficiently

    function scheduleUpdate() {

        if (scrollScheduled) {
            return;
        }

        scrollScheduled = true;

        window.requestAnimationFrame(function () {

            updateActiveSection();

            scrollScheduled = false;

        });

    }


    // 7. Handle explicit navigation clicks

    sections.forEach(function (section) {

        section.link.addEventListener("click", function () {

            selectedSection = section.id;

            setActiveSection(section.id);

            window.clearTimeout(navigationTimer);

            navigationTimer = window.setTimeout(
                function () {

                    selectedSection = null;

                },
                1000
            );

        });

    });


    // 8. Release navigation lock on manual scrolling

    function releaseNavigationLock() {

        selectedSection = null;

        window.clearTimeout(navigationTimer);

        scheduleUpdate();

    }

    window.addEventListener(
        "wheel",
        releaseNavigationLock,
        { passive: true }
    );

    window.addEventListener(
        "touchstart",
        releaseNavigationLock,
        { passive: true }
    );


    // 9. Register scroll and resize listeners

    window.addEventListener(
        "scroll",
        scheduleUpdate,
        { passive: true }
    );

    window.addEventListener(
        "resize",
        scheduleUpdate
    );


    // 10. Initialize navigation state

    const initialSection = sections.find(
        function (section) {

            return `#${section.id}` === window.location.hash;
        }
    );

    if (initialSection) {

        setActiveSection(initialSection.id);

    } else {

        updateActiveSection();

    }

});