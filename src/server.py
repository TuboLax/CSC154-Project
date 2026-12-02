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

# make mode flag global
malicious = False
malicious_input: int | None = None  # attack type chosen at startup (1-4)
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

# Malicious mode attacks
# flips one byte of ciphertext
def attack_flip_ciphertext(raw_bytes: bytes) -> bytes:
    pkg = parse_json(raw_bytes)
    raw_ct = bytearray(b64d(str(pkg["ciphertext"])))
    raw_ct[0] ^= 0xFF
    pkg["ciphertext"] = b64e(raw_ct)
    return json.dumps(pkg).encode("utf-8")

# adjusts the message number in the header
def attack_tamper_msg_number(raw_bytes: bytes) -> bytes:
    pkg = parse_json(raw_bytes)
    try:
        new_number = str(int(pkg["message_number"]) + 100)
    except (KeyError, TypeError, ValueError):
        new_number = "999999"
    pkg["message_number"] = new_number
    return json.dumps(pkg).encode("utf-8")


# malicious variant of message handling function
def handle_chat_message_malicious(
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

    with state_lock:
        online = dict(active_clients)

    payload = raw_bytes
    target = receiver
    action = "relayed"

    if malicious_input == 1:
        # Attack 1: flip a single byte of the ciphertext before forwarding
        payload = attack_flip_ciphertext(raw_bytes)
        action = "attack:flip_ciphertext"
    elif malicious_input == 2:
        # Attack 2: modify the message number in the header
        payload = attack_tamper_msg_number(raw_bytes)
        action = "attack:change_message_number"
    elif malicious_input == 3:
        # Attack 3: deliver the message to the wrong user
        wrong_targets = [u for u in sorted(online) if u not in (sender, receiver)]
        if not wrong_targets:
            send_json(conn, make_error_msg("Wrong-recipient attack needs a third user online."))
            return
        target = wrong_targets[0]
        action = "attack:wrong_recipient"
    elif malicious_input == 4:
        # Attack 4: replay (resend) an earlier valid message
        with state_lock:
            earlier = last_relayed
        if earlier is None:
            action = "relayed (arming replay buffer)"
        else:
            target, payload = earlier
            action = "attack:replay"

    # Log the packet as usual
    log_relayed_message(parse_json(payload), action=action)

    with state_lock:
        last_relayed = (receiver, raw_bytes)
        target_sock = active_clients.get(target)

    if target_sock is None:
        send_json(conn, make_error_msg(f"Recipient '{target}' is not currently online."))
        return

    try:
        send_frame(target_sock, payload)
    except OSError:
        send_json(conn, make_error_msg(f"Failed to deliver message to '{target}'."))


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
        if malicious:
            handle_chat_message_malicious(conn, msg, raw_bytes)
        else:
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
def run_server(host: str, port: int, malicious_mode: bool) -> None:
    global malicious, malicious_input
    malicious = malicious_mode
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_sock:
        server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_sock.bind((host, port))
        server_sock.listen()
        server_sock.settimeout(1.0)  # Allows Ctrl+C to interrupt accept() cleanly

        if malicious:
            print("Which simulated attack type would you like to use? (1-4)")
            print("1: Flip ciphertext byte, 2: Change message number, 3: Deliver to wrong user, 4: Resend earlier message")

            while True:
                try: 
                    malicious_input = int(input("Input: "))
                    if malicious_input < 1 or malicious_input > 4:
                        print("Please try again. Enter a number between 1 and 4.")
                    else:
                        break
                except ValueError:
                    print("Please try again. Enter a number between 1 and 4.")

            print(f"[SERVER] Listening on {host}:{port} in malicious mode using attack pattern {malicious_input}")

        else:
            print(f"[SERVER] Listening on {host}:{port}")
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