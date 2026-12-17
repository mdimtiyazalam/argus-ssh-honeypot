import socket

HOST = "192.168.195.130"
PORT = 2222

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:

    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    server.bind((HOST, PORT))
    server.listen(5)

    print(f"Server listening on {HOST}:{PORT}")

    while True:

        connection, address = server.accept()

        with connection:

            print(f"Connection received from {address}")

            connection.sendall(b"Welcome to the TCP test server\n")