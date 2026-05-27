#!/usr/bin/env python3
"""
IE2102 – Network Programming Assignment
TCP Client
Registration No : IT24103965
SID            : 2410
Port           : 50965
"""

import socket
import sys

HOST    = "127.0.0.1"
PORT    = 50965
TIMEOUT = 30


def send_framed(sock: socket.socket, payload: str) -> None:
    """Send a framed message: LEN:<n>\\n<payload>"""
    data = payload.encode()
    header = f"LEN:{len(data)}\n".encode()
    sock.sendall(header + data)


def recv_response(sock: socket.socket) -> str:
    """Receive a server response (reads until newline)."""
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("Server closed connection.")
        buf += chunk
    return buf.decode().strip()


def print_banner() -> None:
    print("=" * 60)
    print("  IE2102 Network Programming – TCP Client")
    print("  Registration: IT24103965  |  SID: 2410")
    print("=" * 60)
    print("Available commands:")
    print("  REGISTER <username> <password>")
    print("  LOGIN    <username> <password>")
    print("  LOGOUT")
    print("  WHOAMI")
    print("  ECHO     <any text>")
    print("  TIME")
    print("  STORE    <filename> <data>")
    print("  QUIT")
    print("  exit  – quit this client")
    print("=" * 60)


def main() -> None:
    print_banner()

    host = HOST
    port = PORT

    # Allow overriding host/port from command line
    if len(sys.argv) == 3:
        host = sys.argv[1]
        port = int(sys.argv[2])
    elif len(sys.argv) == 2:
        host = sys.argv[1]

    print(f"\nConnecting to {host}:{port} …")

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)
        sock.connect((host, port))
    except Exception as e:
        print(f"[ERROR] Cannot connect: {e}")
        sys.exit(1)

    # Read welcome message
    try:
        welcome = recv_response(sock)
        print(f"[SERVER] {welcome}\n")
    except Exception as e:
        print(f"[ERROR] {e}")
        sock.close()
        sys.exit(1)

    # Interactive command loop
    while True:
        try:
            line = input("client> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nDisconnecting…")
            try:
                send_framed(sock, "QUIT")
                resp = recv_response(sock)
                print(f"[SERVER] {resp}")
            except Exception:
                pass
            break

        if not line:
            continue

        if line.lower() in ("exit", "quit"):
            try:
                send_framed(sock, "QUIT")
                resp = recv_response(sock)
                print(f"[SERVER] {resp}")
            except Exception:
                pass
            break

        # Validate payload size before sending
        if len(line.encode()) > 4096:
            print("[CLIENT ERROR] Payload exceeds 4096 bytes. Not sent.")
            continue

        try:
            send_framed(sock, line)
            resp = recv_response(sock)
            print(f"[SERVER] {resp}")
        except socket.timeout:
            print("[ERROR] Connection timed out.")
            break
        except ConnectionError as e:
            print(f"[ERROR] {e}")
            break
        except Exception as e:
            print(f"[ERROR] Unexpected error: {e}")
            break

    sock.close()
    print("Connection closed.")


if __name__ == "__main__":
    main()
