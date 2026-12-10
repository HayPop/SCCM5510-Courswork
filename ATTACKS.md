# Attacks

<!--
Complete one block per attack. Replace every ___ and every <...> with your own
answer. 

Each attack must target a DIFFERENT security requirement (SR1-SR5), and must
run in both modes:
  python3 <your_attack>.py              (normal mode: the attack should FAIL)
  python3 <your_attack>.py --insecure   (insecure mode: the attack should SUCCEED)

Running against --insecure is how you show the defence is doing the work: the
same attack that fails normally succeeds once the defence is weakened. Your
script should print clearly whether the attack succeeded or failed.
-->

---

## Attack 1: <attack_key_substitution.py>

| | |
|---|---|
| Security requirement targeted | SR4: Two clients can authenticate each other (each can verify the identity of the other) |
| What the attacker achieves | In insecure mode, Alice accepts Bob's maliciously substituted public signing key (Ed25519) and exchange key (X25519), ignoring any verification of the keys and deriving a shared key using the malicious exchange key (X25519). The attacker who substituted the keys maliciously can then decrypt messages sent to Bob from Alice as he holds the exchange key and can derive the shared key Alice has for Bob |
| What the attacker can do (under the threat model) | The attacker can maliciously alter stored public information in USERS without needing the private keys of the USERS themselves|

**Running the attack**

```
 python3 attack_key_substitution.py 
 python3 attack_key_substitution.py --insecure
```

Any set-up (which programs to start first, and in what order), or "None": None

**Expected output**
- Normal mode (attack fails): Failed to verify peer: Invalid peer_id
- Insecure mode (attack succeeds):  Alice sent a message and Bob received it

**Defence**

| | |
|---|---|
| What stops the attack in normal mode? | Before sending a message verify_contact_keys is called which checks if the hash of public signing key (Ed25519) matches the client_id received out of band. Seeing it does not match because the public signing key was substituted an APIError is thrown. If it did pass that check it would still check the signature of the exchange key (X25519) by utilising the malicious key and the signature would fail as it was signed using the authentic signing key |
| Where (file, function, lines) | messaging_client, verify_contact_keys, 527-544 |
| What `--insecure` changes to let the attack through | disables the verify_contact_keys checks meaning it does not check the client id using a hash and does not check the signature against the maliciously substituted keys |

---

## Attack 2: <attack_unauthourised_user.py>

| | |
|---|---|
| Security requirement targeted | SR2: The server can authenticate a client (a user cannot make requests as another user) |
| What the attacker achieves | The attacker (Malory) sends a spoofed envelope to Bob, authenticating her credentials whilst also replacing the "from" field to "alice" where it is recognised as alice by the server as the server does not check if the "from" field in the envelope matches the sender. In turn the attacker (malory) can send any message to Bob whilst impersonating Alice|
| What the attacker can do (under the threat model) | The attacker (Malory) can create a spoofed envelope, changing the "from" field and maliciously target users whilst impersonating another user, allowing for the agreeing of keys and communication of messages |

**Running the attack**

```
python3 attack_unauthourised_user.py
python3 attack_unauthourised_user.py --insecure
```

Any set-up (which programs to start first, and in what order), or "None": None

**Expected output**
- Normal mode (attack fails): server returned 403: envelope sender does not match authenticated caller
- Insecure mode (attack succeeds): forged envelope sent by malory as alice and received by bob

**Defence**

| | |
|---|---|
| What stops the attack in normal mode? | When a message is received by the server it checks the signed information using the signature to verify it is authentic and then before the message is queued, the server checks if the "from" field in the envelope matches the user who actually sent the message, seeing it is not the same user it raises an APIError and does not queue the packet. This is because the attacker authenticates their own request  with their own key meaning the sender is still identified as the attacker. |
| Where (file, function, lines) | messaging_server, get_caller, lines 328-335, messaging_server, check_envelope, lines 509-511 |
| What `--insecure` changes to let the attack through | disables check_envelope so that it does not check if the envelopes "from" field matches the sender of the envelope and in turn, queuing the envelope |
