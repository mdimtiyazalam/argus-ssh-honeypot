
import threading
import time

from honeypot.event_logger import log_event, generate_session_id

barrier = threading.Barrier(3)


def simulate_session(source_port):
    session_id = generate_session_id()

    barrier.wait()

    log_event(
        "connection_received",
        session_id,
        source_ip="192.168.195.131",
        source_port=source_port
    )

    time.sleep(0.1)

    log_event(
        "authentication_failed",
        session_id,
        source_ip="192.168.195.131",
        source_port=source_port,
        username="root",
        authentication_method="password",
        result="failed"
    )

    time.sleep(0.1)

    log_event(
        "connection_closed",
        session_id,
        source_ip="192.168.195.131",
        source_port=source_port
    )


threads = []

for port in [45001, 45002, 45003]:
    thread = threading.Thread(
        target=simulate_session,
        args=(port,)
    )

    threads.append(thread)
    thread.start()

for thread in threads:
    thread.join()

print("Concurrent logging test completed")
