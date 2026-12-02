import argparse
import json
import socket
import threading

from typing import Any
from datetime import datetime, timezone
from pathlib import Path

from src.shared_functions import *

# --- Shared Server State ---

state_lock = threading.Lock()
public_keys: dict[str, str] = {}               # username -> PEM string
active_clients: dict[str, socket.socket] = {}  # username -> client socket
last_relayed: tuple[str, bytes] | None = None  # (receiver, raw_bytes) for replay mode

log_lock = threading.Lock()
SERVER_LOG_PATH = Path("logs/server_relay.jsonl")


# --- Logging ---

def log_relayed_message(packet: dict[str, Any], action: str = "relayed") -> None:
    """Append a relayed packet to the JSONL log and print it to the server console."""
    SERVER_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

    entry: dict[str, Any] = {
        "logged_at": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "packet": packet,
    }
    line = json.dumps(entry)

    with log_lock:
        with SERVER_LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(line + "\n")

    print(f"[SERVER LOG | {action}] {line}")


# --- Directory & Routing Helpers ---

# Send the client list to all users
def broadcast_user_list() -> None:
    with state_lock:
        users = sorted(active_clients.keys())
        targets = list(active_clients.items())

    payload = make_user_list_msg(users)
    for username, sock in targets:
        try:
            send_json(sock, payload)
        except OSError:
            print(f"[WARN] Failed to send user list to {username}.")


def handle_register(conn: socket.socket, msg: dict[str, Any]) -> str | None:
    username = msg.get("username")
    public_key = msg.get("public_key")
    if not isinstance(username, str) or not isinstance(public_key, str) or not username.strip():
        send_json(conn, make_error_msg("Registration requires non-empty 'username' and 'public_key'."))
        return None

    with state_lock:
        if username in active_clients:
            send_json(conn, make_error_msg(f"Username '{username}' is already connected."))
            return None
        public_keys[username] = public_key
        active_clients[username] = conn

    print(f"[REGISTER] {username} connected.")
    broadcast_user_list()
    return username


def handle_key_request(conn: socket.socket, msg: dict[str, Any]) -> None:
    target = msg.get("target")
    if not isinstance(target, str):
        send_json(conn, make_error_msg("key_request requires a string 'target'."))
        return

    with state_lock:
        pem = public_keys.get(target)

    if pem is None:
        send_json(conn, make_error_msg(f"Unknown user: '{target}'."))
    else:
        send_json(conn, make_key_response_msg(target, pem))

# Server doesn't handle any internal information, just routing
def handle_chat_message(
    conn: socket.socket,
    msg: dict[str, Any],
    raw_bytes: bytes,
) -> None:
    global last_relayed

    sender = msg.get("sender")
    receiver = msg.get("receiver")
    if not isinstance(sender, str) or not isinstance(receiver, str):
        send_json(conn, make_error_msg("chat_message missing 'sender' or 'receiver'."))
        return

    # Log the opaque JSON packet (base64 ciphertext, no plaintext or usable AES key)
    log_relayed_message(msg, action="relayed")

    with state_lock:
        last_relayed = (receiver, raw_bytes)
        target_sock = active_clients.get(receiver)

    if target_sock is None:
        send_json(conn, make_error_msg(f"Recipient '{receiver}' is not currently online."))
        return

    try:
        send_frame(target_sock, raw_bytes)
    except OSError:
        send_json(conn, make_error_msg(f"Failed to deliver message to '{receiver}'."))

# function to route one frame
def dispatch_message(
    conn: socket.socket,
    raw_bytes: bytes,
    current_user: str | None,
) -> str | None:
    msg = parse_json(raw_bytes)
    msg_type: str = msg["type"]

    if msg_type == "register":
        return handle_register(conn, msg)

    if current_user is None:
        send_json(conn, make_error_msg("You must register before sending other requests."))
        return None

    if msg_type == "list_users":
        with state_lock:
            users = sorted(active_clients.keys())
        send_json(conn, make_user_list_msg(users))
    elif msg_type == "key_request":
        handle_key_request(conn, msg)
    elif msg_type == "chat_message":
        handle_chat_message(conn, msg, raw_bytes)
    else:
        send_json(conn, make_error_msg(f"Unknown message type: '{msg_type}'."))

    return current_user

# Function for new connection from client
# launches new thread and closes once client is no longer active
def client_thread(conn: socket.socket, client_addr: str) -> None:
    current_user: str | None = None
    print(f"[CONNECT] Incoming connection from {client_addr}")

    try:
        while True:
            raw_bytes = recv_frame(conn)
            try:
                current_user = dispatch_message(conn, raw_bytes, current_user)
            except ValueError as e:
                send_json(conn, make_error_msg(str(e)))
    except (ConnectionError, OSError):
        pass
    finally:
        if current_user is not None:
            with state_lock:
                if active_clients.get(current_user) is conn:
                    del active_clients[current_user]
            print(f"[DISCONNECT] {current_user} ({client_addr}) disconnected.")
            broadcast_user_list()
        else:
            print(f"[DISCONNECT] Unregistered client {client_addr} disconnected.")
        conn.close()

# main loop for server
# Keeps running and handling clients until sent interrupt
# TODO: add malicious mode commands
def run_server(host: str, port: int, malicious: bool) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_sock:
        server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_sock.bind((host, port))
        server_sock.listen()
        server_sock.settimeout(1.0)  # Allows Ctrl+C to interrupt accept() cleanly

        mode_label = "MALICIOUS" if malicious else "NORMAL"
        print(f"[SERVER] Listening on {host}:{port} ({mode_label} mode)")

        try:
            while True:
                try:
                    conn, addr = server_sock.accept()
                except socket.timeout:
                    continue

                t = threading.Thread(
                    target=client_thread,
                    args=(conn, str(addr)),
                    daemon=True,
                )
                t.start()
        except KeyboardInterrupt:
            print("\n[SERVER] Shutting down...")

# Argument handling I found
def main() -> None:
    parser = argparse.ArgumentParser(description="CSC154 Secure Chat Relay Server")
    parser.add_argument("--host", default="127.0.0.1", help="Host interface to bind")
    parser.add_argument("--port", type=int, default=42069, help="TCP port to listen on")
    parser.add_argument("--malicious", action="store_true", help="Enable malicious attack mode")
    args = parser.parse_args()

    run_server(args.host, args.port, args.malicious)


if __name__ == "__main__":
    main()