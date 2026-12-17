
import logging
import json
from datetime import datetime, timezone
from pathlib import Path
import uuid

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "events.jsonl"

LOG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)

logger = logging.getLogger("ssh_honeypot")
logger.setLevel(logging.INFO)
logger.propagate = False

if not logger.handlers:
    file_handler = logging.FileHandler(
        LOG_FILE,
        mode="a",
        encoding="utf-8"
    )

    file_handler.setFormatter(
        logging.Formatter("%(message)s")
    )

    logger.addHandler(file_handler)

LOG_FILE.chmod(0o600)


def generate_session_id():
    return str(uuid.uuid4())


def log_event(event_type, session_id, **details):
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "session_id": session_id,
        **details
    }

    logger.info(json.dumps(event))
