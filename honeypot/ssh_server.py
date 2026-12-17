import socket
import threading
import paramiko
import time

from pathlib import Path
from honeypot.event_logger import generate_session_id, log_event


# ========================================
# 1. Server Configuration
# ========================================

HOST = "192.168.195.130"
PORT = 2222

BACKLOG = 10

MAX_CONCURRENT_CONNECTIONS = 20
NEGOTIATION_TIMEOUT = 10
CONNECTION_TIMEOUT = 30


# ========================================
# 2. Connection Resource Protection
# ========================================

connection_slots = threading.BoundedSemaphore(
    MAX_CONCURRENT_CONNECTIONS
)


# ========================================
# 3. SSH Host Key
# ========================================

BASE_DIR = Path(__file__).resolve().parent.parent

HOST_KEY_PATH = (
    BASE_DIR / "config" / "keys" / "ssh_host_rsa_key"
)

host_key = paramiko.RSAKey.from_private_key_file(
    str(HOST_KEY_PATH)
)

print("SSH host key loaded successfully")
print(f"Key algorithm: {host_key.get_name()}")
print(f"Key size: {host_key.get_bits()} bits")


# ========================================
# 4. SSH Authentication Handling
# ========================================

class HoneypotServer(paramiko.ServerInterface):

    def __init__(self, session_id, client_address):

        self.session_id = session_id
        self.source_ip = client_address[0]
        self.source_port = client_address[1]

    def get_allowed_auths(self, username):

        return "password"

    def check_auth_password(self, username, password):

        print(f"Authentication attempt: {username!r}")

        log_event(
            "authentication_failed",
            self.session_id,
            source_ip=self.source_ip,
            source_port=self.source_port,
            username=username,
            authentication_method="password",
            result="failed"
        )

        return paramiko.AUTH_FAILED


# ========================================
# 5. Individual Connection Handling
# ========================================

def handle_connection(client_socket, client_address):

    transport = None
    session_id = generate_session_id()

    source_ip, source_port = client_address

    try:

        print(f"Connection received from {client_address}")

        log_event(
            "connection_received",
            session_id,
            source_ip=source_ip,
            source_port=source_port
        )

        transport = paramiko.Transport(client_socket)

        transport.banner_timeout = NEGOTIATION_TIMEOUT
        transport.handshake_timeout = NEGOTIATION_TIMEOUT

        transport.add_server_key(host_key)

        server = HoneypotServer(
            session_id,
            client_address
        )

        negotiation_complete = threading.Event()

        transport.start_server(
            event=negotiation_complete,
            server=server
        )

        if not negotiation_complete.wait(
            timeout=NEGOTIATION_TIMEOUT
        ):

            raise TimeoutError(
                "SSH negotiation exceeded the allowed time"
            )

        if not transport.is_active():

            negotiation_error = transport.get_exception()

            if negotiation_error is not None:
                raise negotiation_error

            raise ConnectionError(
                "SSH negotiation did not complete successfully"
            )

        deadline = time.monotonic() + CONNECTION_TIMEOUT

        while (
            transport.is_active()
            and time.monotonic() < deadline
        ):

            time.sleep(0.5)

    except Exception as error:

        print(f"SSH connection error: {error!r}")

        log_event(
            "connection_error",
            session_id,
            source_ip=source_ip,
            source_port=source_port,
            error_type=type(error).__name__
        )

    finally:

        try:

            if transport is not None:
                transport.close()

        except Exception as error:

            print(f"Transport cleanup error: {error!r}")

        finally:

            try:

                client_socket.close()

            except OSError as error:

                print(f"Socket cleanup error: {error!r}")

            finally:

                log_event(
                    "connection_closed",
                    session_id,
                    source_ip=source_ip,
                    source_port=source_port
                )

                print(f"Connection closed: {client_address}")


# ========================================
# 6. Managed Connection Worker
# ========================================

def connection_worker(client_socket, client_address):

    try:

        handle_connection(
            client_socket,
            client_address
        )

    finally:

        connection_slots.release()


# ========================================
# 7. Main SSH Server
# ========================================

def start_server():

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    ) as server_socket:

        server_socket.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        server_socket.bind((HOST, PORT))

        server_socket.listen(BACKLOG)

        print(f"SSH honeypot listening on {HOST}:{PORT}")

        print(
            f"Maximum concurrent connections: "
            f"{MAX_CONCURRENT_CONNECTIONS}"
        )

        print(
            f"SSH negotiation timeout: "
            f"{NEGOTIATION_TIMEOUT} seconds"
        )

        print(
            f"SSH session timeout: "
            f"{CONNECTION_TIMEOUT} seconds"
        )

        try:

            while True:

                client_socket, client_address = (
                    server_socket.accept()
                )

                if not connection_slots.acquire(
                    blocking=False
                ):

                    print(
                        "Connection rejected: "
                        f"capacity reached for {client_address}"
                    )

                    client_socket.close()

                    continue

                try:

                    client_thread = threading.Thread(
                        target=connection_worker,
                        args=(
                            client_socket,
                            client_address
                        ),
                        daemon=True
                    )

                    client_thread.start()

                except Exception as error:

                    try:

                        client_socket.close()

                    finally:

                        connection_slots.release()

                    print(
                        f"Unable to start connection worker: "
                        f"{error!r}"
                    )

        except KeyboardInterrupt:

            print("\nSSH honeypot stopped")


if __name__ == "__main__":

    start_server()