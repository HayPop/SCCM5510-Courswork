import os
import shutil
import tempfile
import threading
import time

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



def attack_script(insecure: bool):
    source = os.path.abspath(".")
    base = tempfile.mkdtemp(prefix="atk_")
    workdir = os.path.join(base, "run")
    shutil.copytree(source, workdir, ignore=shutil.ignore_patterns("__pycache__", "atk_*"))

    host = "localhost"
    port = 8443
    
    os.chdir(workdir)
    messaging_server.INSECURE = insecure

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
            insecure=True
        )
        alice.connect()
        

        bob = messaging_client.MessagingClient(
            host = "localhost",
            port = 8443,
            state_path="bob.state",
            name = "bob",
            insecure=True
        )
        bob.connect()


        malory = messaging_client.MessagingClient(
            host = "localhost",
            port = 8443,
            state_path="malory.state",
            name = "malory",
            insecure=True
        )
        malory.connect()

        forged_envelope = {
            "from": alice.client_id,
            "to": bob.client_id,
            "type": "message",
            "message": messaging_client.b64e(b"COMPLETELY NORMAL MESSAGE"),
            "nonce": messaging_client.b64e(b"875665354862"),
        }   

        try:
            resp = malory._request("POST", "/send", body=forged_envelope)
            print("Attack succeeded: forged envelope sent by malory as alice and received by bob")
        except messaging_client.ServerError as e:
            print("Attack Failed")
        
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





    





