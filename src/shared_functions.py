import os
import base64
import hashlib
import time
import json
import socket

from typing import Any, cast

from cryptography.hazmat.primitives.asymmetric import rsa, padding, utils
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag
from pathlib import Path

# decoder from Sample Code to print b64 bytes
def b64(data: bytes) -> str:
    """Show bytes as readable base64 text (shortened if long)."""
    s = base64.b64encode(data).decode()
    return s if len(s) <= 60 else s[:60] + "..."

# New helpers to encode/decode b64
def b64e(data: bytes | bytearray) -> str:
    return base64.b64encode(data).decode("utf-8")

def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("utf-8"))

# variables from sample code
OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)

PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)
# new function to build the payload
def build_and_hash_payload(
        sender: str,
        receiver: str, 
        msg_number: str, 
        timestamp: str, 
        encrypted_key: str, 
        nonce: str, 
        ciphertext: str
    ) -> bytes:
    payload = "|".join([
        sender,
        receiver,
        msg_number,
        timestamp,
        encrypted_key,
        nonce,
        ciphertext
    ])
    return hashlib.sha256(payload.encode("utf-8")).digest()

# Function to build the header
def make_header(sender: str, receiver: str, message_number: str) -> dict[str, str]:
    return {
            "sender": sender,
            "receiver": receiver,
            "message_number": message_number,
            "timestamp": str(time.time())
        }


#key setup from sample-code.py
def generate_keypair(name: str, password: str) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    password_bytes = password.encode("utf-8")
    """Create an RSA key pair, save it to PEM files, return (private, public)."""

    # setup user directory and open required files
    user_directory = f"users/{name}"
    os.makedirs(user_directory, exist_ok=True)
    private_path = Path(f"{user_directory}/{name}_private.pem")
    public_path = Path(f"{user_directory}/{name}_public.pem")

    # check if files exist first to avoid rewriting every time
    if private_path.exists():
        with private_path.open("rb") as f:
            loaded_priv = serialization.load_pem_private_key(f.read(), password_bytes)
        if not isinstance(loaded_priv, rsa.RSAPrivateKey):
            raise TypeError(f"{private_path} does not contain an RSA private key.")
        private_key = loaded_priv
        print(f"Opened {name}_private.pem and", end="")
    else:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with open(private_path, "wb") as f:
            f.write(
                private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.BestAvailableEncryption(
                        password_bytes),))
        print(f"Created {name}_private.pem and", end="")

    if public_path.exists():
        with public_path.open("rb") as f:
            loaded_pub = serialization.load_pem_public_key(f.read())
        if not isinstance(loaded_pub, rsa.RSAPublicKey):
            raise TypeError(f"{public_path} does not contain an RSA public key.")
        public_key = loaded_pub
        print(f" opened {name}_public.pem")
    else:
        public_key = private_key.public_key()
        with open(public_path, "wb") as f:
            f.write(
                public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,))
        print(f" created {name}_public.pem")

    return private_key, public_key

# send function from sample-code.py
def sender_encrypt_and_sign(
        message: str, 
        receiver_public_key: rsa.RSAPublicKey, 
        sender_private_key: rsa.RSAPrivateKey, 
        header: dict[str, str]
    ) -> bytes:
    
    print("\n========== SENDER (User A) ==========")
    data = message.encode("utf-8")

    # 1. AES key + encrypt message
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, data, None)
    print(f"[1] AES-256 key generated : {b64(aes_key)}")
    print(f"[2] Encrypted message     : {b64(ciphertext)}")

    # 2. Encrypt AES key with receiver's public key
    encrypted_aes_key = receiver_public_key.encrypt(aes_key, OAEP)
    print(f"[3] AES key encrypted with User B's public key: {b64(encrypted_aes_key)}")

    # 3. Hash the message
    sender = header["sender"]
    receiver = header["receiver"]
    timestamp = header["timestamp"]
    message_number = header["message_number"]
    b64_key = b64e(encrypted_aes_key)
    b64_nonce = b64e(nonce)
    b64_ciphertext = b64e(ciphertext)

    digest = build_and_hash_payload(
            sender, 
            receiver, 
            message_number, 
            timestamp, 
            b64_key, 
            b64_nonce, 
            b64_ciphertext
        )
    
    print(f"[4] SHA-256 hash of message: {digest.hex()}")

    # 4. Sign the hash with sender's private key
    signature = sender_private_key.sign(digest, PSS, utils.Prehashed(hashes.SHA256()))
    print(f"[5] Signature (User A's private key): {b64(signature)}")

    # This bundle is what would be "sent" to User B
    return json.dumps({
        "type": "chat_message",
        "sender": header["sender"],
        "receiver": header["receiver"],
        "message_number": header["message_number"],
        "timestamp": header["timestamp"],
        "encrypted_aes_key": b64_key,
        "nonce": b64_nonce,
        "ciphertext": b64_ciphertext,
        "signature": b64e(signature)
    }).encode("utf-8")

# receive function from sample-code.py
def receiver_decrypt_and_verify(package: bytes, receiver_private_key: rsa.RSAPrivateKey, sender_public_key: rsa.RSAPublicKey):
    # First convert raw bytes back into json dict
    package_dict: dict[str, str] = json.loads(package.decode("utf-8"))
    print("\n========== RECEIVER (User B) ==========")

    # build components from package
    sender = package_dict["sender"]
    receiver = package_dict["receiver"]
    timestamp = package_dict["timestamp"]
    message_number = package_dict["message_number"]
    b64_key = package_dict["encrypted_aes_key"]
    b64_nonce = package_dict["nonce"]
    b64_ciphertext = package_dict["ciphertext"]
    
    digest = build_and_hash_payload(
            sender, 
            receiver, 
            message_number, 
            timestamp, 
            b64_key, 
            b64_nonce, 
            b64_ciphertext
        )

    # Verify signature before decrypting
    try:
        sender_public_key.verify(
            b64d(package_dict["signature"]), digest, PSS, utils.Prehashed(hashes.SHA256())
        )
        print("[4] Signature VALID: message is from User A and unchanged.")
    except InvalidSignature:
        print("[X] Signature INVALID: not from User A, or message was altered.")
        raise InvalidSignature

    # 1. Recover AES key with receiver's private key
    try:
        aes_key = receiver_private_key.decrypt(b64d(package_dict["encrypted_aes_key"]), OAEP)
    except ValueError:
        print("[X] Could not decrypt the AES key (wrong key or corrupted).")
        raise ValueError
    print(f"[1] AES key recovered with User B's private key: {b64(aes_key)}")

    # 2. Decrypt the message (GCM also checks it wasn't modified)
    try:
        data = AESGCM(aes_key).decrypt(b64d(package_dict["nonce"]), b64d(package_dict["ciphertext"]), None)
    except InvalidTag:
        print("[X] Decryption failed: ciphertext was tampered with.")
        raise InvalidTag
    message = data.decode("utf-8")
    print(f"[2] Decrypted message: {message}")

    # 3. Hash the decrypted message
    print(f"[3] SHA-256 hash of decrypted message: {digest.hex()}")

    # 4. Verify signature with sender's public key

    return message

# Function to load json logs
def get_logs(name: str) -> dict[str, str]:
    # setup user directory and open required files
    user_directory = f"users/{name}"
    os.makedirs(user_directory, exist_ok=True)

    log_path = Path(f"{user_directory}/{name}_log.txt")

    # check if file exists first to avoid rewriting every time
    if log_path.exists():
        with log_path.open("r") as f:
            return json.load(f)
        print(f"Opened {name}_log.txt")
    return {}

# function to save json logs
def save_logs(name: str, data: dict[str, str]) -> None:
    # setup user directory and open required files
        user_directory = f"users/{name}"
        os.makedirs(user_directory, exist_ok=True)
    
        log_path = Path(f"{user_directory}/{name}_log.txt")
    
        # check if file exists first to avoid rewriting every time
        if log_path.exists():
            with log_path.open("w") as f:
                json.dump(data, f)
            print(f"Saved {name}_log.txt")

# function to organize tcp lengths
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket connection closed.")
        buf.extend(chunk)
    return bytes(buf)

# function to receive packet
def send_frame(sock: socket.socket, payload: bytes) -> None:
    header = len(payload).to_bytes(4, "big")
    sock.sendall(header + payload)

# function to send packet
def recv_frame(sock: socket.socket) -> bytes:
    """Receive one length-prefixed frame of raw bytes."""
    length = int.from_bytes(_recv_exact(sock, 4), "big")
    return _recv_exact(sock, length)

# function to send json
def send_json(sock: socket.socket, payload: dict[str, Any]) -> None:
    """Serialize a dictionary to UTF-8 JSON and send it as a framed packet."""
    send_frame(sock, json.dumps(payload).encode("utf-8"))

# function to convert json to python object
def parse_json(raw_bytes: bytes) -> dict[str, Any]:
    """Decode raw UTF-8 JSON bytes into a typed dict with a valid 'type' field."""
    loaded: Any = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError("Invalid message: expected a JSON object.")
    obj = cast(dict[str, Any], loaded)
    if not isinstance(obj.get("type"), str):
        raise ValueError("Invalid message: missing string 'type' field.")
    return obj


# --- PEM Conversion Helpers ---

def rsa_public_key_to_pem(public_key: rsa.RSAPublicKey) -> str:
    """Convert an RSAPublicKey object into a UTF-8 PEM string for JSON transport."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def pem_to_rsa_public_key(pem_str: str) -> rsa.RSAPublicKey:
    """Convert a UTF-8 PEM string back into an RSAPublicKey object."""
    key = serialization.load_pem_public_key(pem_str.encode("utf-8"))
    if not isinstance(key, rsa.RSAPublicKey):
        raise TypeError("Received public key is not an RSA key.")
    return key


# --- JSON Message Builders ---

def make_register_msg(username: str, public_key_pem: str) -> dict[str, Any]:
    return {
        "type": "register",
        "username": username,
        "public_key": public_key_pem,
    }


def make_list_users_msg() -> dict[str, Any]:
    return {
        "type": "list_users",
    }


def make_user_list_msg(users: list[str]) -> dict[str, Any]:
    return {
        "type": "user_list",
        "users": users,
    }


def make_key_request_msg(target: str) -> dict[str, Any]:
    return {
        "type": "key_request",
        "target": target,
    }


def make_key_response_msg(username: str, public_key_pem: str) -> dict[str, Any]:
    return {
        "type": "key_response",
        "username": username,
        "public_key": public_key_pem,
    }


def make_error_msg(reason: str) -> dict[str, Any]:
    return {
        "type": "error",
        "message": reason,
    }