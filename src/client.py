import socket
import threading
from typing import Any, cast

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa

from src.shared_functions import *

# Shared state accessed by both the main thread and receive thread
state_lock = threading.Lock()
key_cache: dict[str, rsa.RSAPublicKey] = {}
key_event = threading.Event()
stop_event = threading.Event()

# Receive thread only state
highest_seen: dict[str, int] = {}
pending_messages: dict[str, list[tuple[bytes, dict[str, Any]]]] = {}


def process_chat_message(
    raw_bytes: bytes,
    msg: dict[str, Any],
    my_priv: rsa.RSAPrivateKey,
    sender_pub: rsa.RSAPublicKey,
) -> None:
    # Verify that the message is safe, and print outputs
    sender = str(msg["sender"])
    try:
        msg_num = int(msg["message_number"])
    except (KeyError, ValueError):
        print(f"\n[REJECTED] Malformed message number from {sender}.")
        return

    # 1. Replay check (reject repeated or lower message numbers)
    last_num = highest_seen.get(sender, 0)
    if msg_num <= last_num:
        print(
            f"\n[REJECTED] Replay detected from {sender}: "
            f"message #{msg_num} already seen (highest accepted: #{last_num})."
        )
        return

    # 2. Verify signature, decrypt AES key, and decrypt ciphertext
    try:
        plaintext = receiver_decrypt_and_verify(raw_bytes, my_priv, sender_pub)
    except InvalidSignature:
        print(
            f"\n[REJECTED] Message #{msg_num} from {sender}: "
            "invalid signature (message or header was tampered with)."
        )
        return
    except ValueError:
        print(
            f"\n[REJECTED] Message #{msg_num} from {sender}: "
            "AES key could not be decrypted (not intended for this client or corrupted)."
        )
        return
    except InvalidTag:
        print(
            f"\n[REJECTED] Message #{msg_num} from {sender}: "
            "AES-GCM authentication tag failed (ciphertext corrupted)."
        )
        return

    # 3. Only update highest_seen AFTER verification and decryption succeed
    highest_seen[sender] = msg_num
    print(f"\n[VERIFIED] {sender} (#{msg_num}): {plaintext}")

# receive messages while not interrupting user
def handle_chat_message(
    sock: socket.socket,
    raw_bytes: bytes,
    msg: dict[str, Any],
    my_priv: rsa.RSAPrivateKey,
) -> None:
    sender = str(msg.get("sender", ""))
    if not sender:
        print("\n[REJECTED] Incoming chat message missing 'sender' field.")
        return

    with state_lock:
        sender_pub = key_cache.get(sender)

    if sender_pub is None:
        # Queue the message and request the sender's key without blocking the receive loop
        pending_messages.setdefault(sender, []).append((raw_bytes, msg))
        send_json(sock, make_key_request_msg(sender))
        return

    process_chat_message(raw_bytes, msg, my_priv, sender_pub)


def handle_key_response(
    msg: dict[str, Any],
    my_priv: rsa.RSAPrivateKey,
) -> None:
    username = str(msg["username"])
    pem_str = str(msg["public_key"])
    pub_key = pem_to_rsa_public_key(pem_str)

    with state_lock:
        key_cache[username] = pub_key

    # Wake up the main thread if it was waiting to send a message
    key_event.set()

    # Flush any incoming messages that were waiting on this sender's public key
    queued = pending_messages.pop(username, [])
    for raw_bytes, queued_msg in queued:
        process_chat_message(raw_bytes, queued_msg, my_priv, pub_key)


def handle_user_list(msg: dict[str, Any]) -> None:
    raw_users = msg.get("users")
    if not isinstance(raw_users, list):
        return
    users = [str(u) for u in cast(list[Any], raw_users)]
    print(f"\n[ONLINE USERS] {', '.join(users) if users else '(none)'}")


def handle_error(msg: dict[str, Any]) -> None:
    print(f"\n[SERVER ERROR] {msg.get('message', 'Unknown error')}")
    # Unblock the main thread if a key_request failed for an unknown user
    key_event.set()

# Main thread to loop while using the application
def receive_loop(sock: socket.socket, my_priv: rsa.RSAPrivateKey) -> None:
    while not stop_event.is_set():
        try:
            raw_bytes = recv_frame(sock)
            msg = parse_json(raw_bytes)
        except ConnectionError:
            if not stop_event.is_set():
                print("\n[DISCONNECTED] Lost connection to server.")
                stop_event.set()
            break
        except (ValueError, KeyError, TypeError) as e:
            print(f"\n[ERROR] Received malformed packet: {e}")
            continue

        msg_type = msg["type"]
        if msg_type == "chat_message":
            handle_chat_message(sock, raw_bytes, msg, my_priv)
        elif msg_type == "key_response":
            handle_key_response(msg, my_priv)
        elif msg_type == "user_list":
            handle_user_list(msg)
        elif msg_type == "error":
            handle_error(msg)
        else:
            print(f"\n[WARNING] Unknown message type: {msg_type}")

        print("> ", end="", flush=True)