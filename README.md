# Secure Messaging System: README

<!--
HOW TO COMPLETE THIS FILE
- Replace every ___ with your own answer. 
- Keep answers short: one or two sentences is usually enough.
- "Where" means the file, the function, and the line numbers, e.g. messaging_client.py, protect_message, lines 120-138
  Check the line numbers are correct in the version you submit.
- If you have not fully met a requirement, say so and explain what is missing.
-->

---

## 1. Keys

List every key or key pair your system uses, one per row. The first row is a
worked example showing the level of detail expected; replace it with your own.

| Key | Algorithm | Long-term or short-term? | Held by | Used for | Created in (file, function, lines) |
|---|---|---|---|---|---|
| *(example)* User encryption key pair | RSA | Long-term | Each user (private); others hold the public half | Encrypting messages to this user so only the user can decrypt | messaging_client.py, create_identity, lines 00-00 |
This is only an example of the detail and format expected, not a suggested design.
| User signing key pair | Ed25519 | Long term | Each user (private), other users and the server hold public half  | Signing authourised header info, signing the user's public X25519, signing client_id and peer_id in a key setup envelope   | messaging_client.py, create_identity, lines 300-306 |

| User exchange key pair | X25519 | Long-term | Each user (private), other users hold public half | Creating a shared secret key (Diffie-Hellman) with peer to only allow those users to decrypt messages | messaging_client.py, create_identity, lines 310-316 |
| Shared secret session key | HKDF (SHA256) | short term (per peer) | Each user in the user pair | Encrypting messages (AESGCM) before sending them to target. Decrypting messages from user with same shared key | messaging_client.py, agree_key, lines 561-565 |

---

## 2. Security requirements

For each requirement, explain in one or two sentences how your design meets it, then point to the code that does it. 
If you did not fully meet it, say what is missing instead.

### SR1: Secure channel to the server
> Traffic between a client and the server is confidential and cannot be modified undetected, and a client can tell it is talking to the genuine server rather than an impostor.

| | |
|---|---|
| How your design meets this | When the server is setup a TLS certificate is built and the server is wrapped (ThreadingHTTPServer). Client connects to server via a https connection and asks for its certificate to prove authenticity and if it is it will communicate with that server|
| Where (file, function, lines) | messaging_client, server_options, line 419, messaging_server, setup_server_security, lines 218-265 |

### SR2: The server can authenticate a client
> A user cannot make requests as another user.

| | |
|---|---|
| How your design meets this | Before an envelope is sent the header information (method, path, timestamp, body) is signed by the users key where server then uses the users public key to verify that header information. Before the message is queued in server, the server checks if the envelopes from field matches the user who sent the envelope |
| Where (file, function, lines) | messaging_server, get_caller 296-339, messaging_server, check_envelope, 509-511 |

### SR3: Two clients establish a shared secret key
> Two clients can establish a shared secret key that the server, and anyone else, cannot learn.

| | |
|---|---|
| How your design meets this | After the user verifies its peer's exchange key using its signature, the user creates a raw shared secret key using the peers exchange key (X25519) and the user's private exchange key (X25519) and derives a symmetric key using HKDF, saving it in its own state for further use (encrypting messages). The peer follows the same using the user's exchange key and in turn owns the same shared secret key |
| Where (file, function, lines) | messaging_client, agree_key, lines 559-571 |

### SR4: Two clients can authenticate each other
> Each client can verify the identity of the other.

| | |
|---|---|
| How your design meets this | The user creates its client_id by hashing its public signing key (Ed25519) as well as the user also signing its exchange key (X25519) using its signing key (Ed25519) with that signature being stored in state alongside those keys. Both the client_id and the exchange key are verified everytime the user connects to a peer by utilising the peers public signing key (Ed25519)|
| Where (file, function, lines) | messaging_client, verify_contact_keys, lines 527-544 |

### SR5: Message confidentiality and integrity
> Message contents are confidential and their integrity is protected against both a network attacker and a curious server. Only the two clients, and not the server, can read or alter the message contents undetected.

| | |
|---|---|
| How your design meets this | The user's plaintext message is encrypted using AES-GCM with a fresh 12 byte nonce and the shared secret session key with the peer with the nonce, placeing it inside the envelope so the server can only see the encrypted message and nonce however with no shared key it cannot decrypt the message. When the message is received the peer decrypts the message using AES-GCM, the received nonce and the derived shared key and if the AES-GCM tag has been altered or the wrong key is used it will not allow decryption of the message. |
| Where (file, function, lines) | messaging_client, send_message, 619-631, messaging_client, unprotect_message, 705-710 |

---
