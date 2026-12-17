
from honeypot.event_logger import log_event, generate_session_id

session_id = generate_session_id()

log_event(
    "connection_received",
    session_id,
    source_ip="192.168.195.131",
    source_port=45000
)

log_event(
    "authentication_failed",
    session_id,
    source_ip="192.168.195.131",
    source_port=45000,
    username="root",
    authentication_method="password",
    result="failed"
)

log_event(
    "connection_closed",
    session_id,
    source_ip="192.168.195.131",
    source_port=45000
)

print("Test events generated successfully")
print(f"Session ID: {session_id}")
