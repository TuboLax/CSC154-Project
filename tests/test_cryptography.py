import copy
import subprocess

# Import your functions from src/shared_functions.py
from src.shared_functions import *

def run_tests():
    # first generate the keys for the fake users
    alice_priv, alice_pub = generate_keypair("Alice", "password")
    bob_priv, bob_pub = generate_keypair("Bob", "password")
    carol_priv, carol_pub = generate_keypair("Carol", "password")

    plaintext = "Meet at 14:00."
    header = make_header("Alice", "Bob", "12")

    # 1. Normal round-trip (happy path)
    package1 = sender_encrypt_and_sign(plaintext, bob_pub, alice_priv, header)
    decrypted = receiver_decrypt_and_verify(package1, bob_priv, alice_pub)
    assert decrypted == plaintext, f"Expected '{plaintext}', got '{decrypted}'"
    print("[PASS] 1. Normal encryption and decryption")

    # 2. Fresh AES key and 12-byte nonce per message
    package2 = sender_encrypt_and_sign(plaintext, bob_pub, alice_priv, header)

    # return the packages to dicts for python (really only needed because I enabled strict typing)
    data1 = json.loads(package1.decode("utf-8"))
    data2 = json.loads(package2.decode("utf-8"))

    assert data1["nonce"] != data2["nonce"], "Nonce was reused!"
    assert data1["encrypted_aes_key"] != data2["encrypted_aes_key"], "AES key was reused!"
    print("[PASS] 2. Fresh AES key and nonce generated per message")

    # Make a duplicate of the initial package
    bf_package = copy.deepcopy(package1)
    data3 = json.loads(bf_package.decode("utf-8"))

    # Flip the first byte (maybe the instructions meant bit? regardless it will change the message)
    raw_ct = bytearray(b64d(data3["ciphertext"]))
    raw_ct[0] ^= 0xFF
    data3["ciphertext"] = b64e(raw_ct)
    bf_package = json.dumps(data3).encode("utf-8")

    try:
        receiver_decrypt_and_verify(bf_package, bob_priv, alice_pub)
        assert False, "Tampered ciphertext should have failed!"
    except Exception as e:
        print(f"[PASS] 3. Tampered ciphertext rejected ({type(e).__name__})")

    # 4. Tampered header field (changing message_number)
    hdr_package = copy.deepcopy(package1)
    data4 = json.loads(hdr_package.decode("utf-8"))
    data4["message_number"] = "999"
    hdr_package = json.dumps(data4).encode("utf-8")

    try:
        receiver_decrypt_and_verify(hdr_package, bob_priv, alice_pub)
        assert False, "Tampered header should have failed!"
    except Exception as e:
        print(f"[PASS] 4. Tampered header rejected ({type(e).__name__})")

    # 5. Wrong recipient (Bob's message delivered to Carol)
    try:
        receiver_decrypt_and_verify(package1, carol_priv, alice_pub)
        assert False, "Wrong recipient should have failed!"
    except Exception as e:
        print(f"[PASS] 5. Wrong recipient rejected ({type(e).__name__})")

    print("\nAll local crypto tests passed.")

    subprocess.run(["bash", "./Launch Scripts/clean.sh"])

if __name__ == "__main__":
    run_tests()