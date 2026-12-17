import socket
import threading
import time

HOST = "192.168.195.130"
PORT = 2222


def handle_client(client_socket, client_address):
    with client_socket:
        print(f"Connection received from {client_address}")

        client_socket.sendall(
            b"Welcome to the threaded TCP server\n"
        )

        time.sleep(15)

        print(f"Connection closed: {client_address}")


with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    server.bind((HOST, PORT))
    server.listen(5)

    print(f"Server listening on {HOST}:{PORT}")

    while True:
        client_socket, client_address = server.accept()

        client_thread = threading.Thread(
            target=handle_client,
            args=(client_socket, client_address),
            daemon=True
        )

        client_thread.start()