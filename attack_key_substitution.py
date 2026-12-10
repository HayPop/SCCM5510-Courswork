import os
import shutil
import tempfile
import threading


from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import messaging_server
import messaging_client

def alter_record_public_info(target_record: str):
    malicious_private_key_ed = Ed25519PrivateKey.generate()
    malicious_private_key_ed_bytes = malicious_private_key_ed.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()) #Extract the raw bytes of the private key
    malicious_private_key_ed_text = messaging_server.b64e(malicious_private_key_ed_bytes)  # Convert to base64 for storage

    malicious_public_key_ed = malicious_private_key_ed.public_key()
    malicious_public_key_ed_bytes = malicious_public_key_ed.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) #Extract the raw bytes of the public key
    malicious_public_key_ed_text = messaging_server.b64e(malicious_public_key_ed_bytes)  # Convert to base64 for storage

    #################################################################################################

    malicious_private_key_x = X25519PrivateKey.generate()
    malicious_private_key_x_bytes = malicious_private_key_x.private_bytes_raw()
    malicious_private_key_x_text = messaging_server.b64e(malicious_private_key_x_bytes)

    malicious_public_key_x = malicious_private_key_x.public_key()
    malicious_public_key_x_bytes = malicious_public_key_x.public_bytes_raw()
    malicious_public_key_x_text = messaging_server.b64e(malicious_public_key_x_bytes)

    signature = messaging_server.b64e(malicious_private_key_ed.sign(malicious_public_key_x_bytes))

    messaging_server.USERS[target_record]["public_info"]["public_key_ed"] = malicious_public_key_ed_text
    messaging_server.USERS[target_record]["public_info"]["public_key_x"] = malicious_public_key_x_text
    messaging_server.USERS[target_record]["public_info"]["signature"] = signature


def attack_script(insecure: bool):
    source = os.path.abspath(".")
    base = tempfile.mkdtemp(prefix="atk_")
    workdir = os.path.join(base, "run")
    shutil.copytree(source, workdir, ignore=shutil.ignore_patterns("__pycache__", "atk_*"))

    host = "localhost"
    port = 8443
    
    os.chdir(workdir)
    messaging_server.INSECURE = True
    httpd = messaging_server.ThreadingHTTPServer((host, port), messaging_server.Handler)
    httpd = messaging_server.setup_server_security(httpd, host)
    
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    print(f"[server] listening on {host}:{port}" + (" (INSECURE MODE)" if messaging_server.INSECURE else ""),
              flush=True)

    try:
        alice = messaging_client.MessagingClient(
            host ="localhost",
            port = 8443,
            state_path="alice.state",
            name = "alice",
            insecure=insecure
        )
        alice.connect()

        bob = messaging_client.MessagingClient(
            host = "localhost",
            port = 8443,
            state_path="bob.state",
            name = "bob",
            insecure=insecure
        )
        bob.connect()

        alter_record_public_info(bob.client_id)

        alice.send_message(bob.client_id, "COMPLETELY NORMAL MESSAGE")
    finally:
        with messaging_server.LOCK:
            messaging_server.USERS.clear()
            messaging_server.NAMES.clear()
        messaging_server.MAILBOXES.clear()
        httpd.shutdown()
        httpd.server_close()
        os.chdir(source)


if __name__ == "__main__":
    print("*****ATTACK WHEN SYSTEM IS INSECURE*****")
    attack_script(True)
    print("*****ATTACK WHEN SYSTEM IS SECURE*****")
    attack_script(False)





    





