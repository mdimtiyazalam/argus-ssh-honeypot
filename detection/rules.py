DETECTION_WINDOW = 60

FAILED_AUTH_THRESHOLD = 5
UNIQUE_USERNAME_THRESHOLD = 3
CONNECTION_THRESHOLD = 5

RULES = {
    "SSH-001": {
        "name": "Repeated SSH authentication failures",
        "severity": "HIGH",
        "threshold": FAILED_AUTH_THRESHOLD,
        "window": DETECTION_WINDOW
    },
    "SSH-002": {
        "name": "Multiple SSH username attempts",
        "severity": "MEDIUM",
        "threshold": UNIQUE_USERNAME_THRESHOLD,
        "window": DETECTION_WINDOW
    },
    "SSH-003": {
        "name": "Rapid SSH connection attempts",
        "severity": "MEDIUM",
        "threshold": CONNECTION_THRESHOLD,
        "window": DETECTION_WINDOW
    }
}