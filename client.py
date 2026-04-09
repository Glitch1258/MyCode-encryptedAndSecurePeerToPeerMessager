import socket               # For network communication (TCP)
import threading            # To run receiver function in background thread
import os                   # For random bytes (nonces, keys, IVs)
import json                 # To encode/decode messages sent over socket
import base64               # To convert binary data to text (for JSON)

# Cryptography imports for RSA, AES, HMAC, etc.
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asympad
from cryptography.hazmat.primitives import serialization, hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PORT = 5000                 # Fixed port number for the chat program

# ===================== STATES =====================
# RSA handshake states
RSA_IDLE = 0    # No RSA handshake in progress
RSA_WAIT = 1    # Waiting for response after sending RSA init
RSA_DONE = 2    # RSA handshake completed successfully

rsa_state = RSA_IDLE        # Current state of RSA handshake

# ===================== UTIL =====================
# Helper to base64 encode bytes -> string (for JSON)
def b64e(b): return base64.b64encode(b).decode()

# Helper to base64 decode string -> bytes
def b64d(s): return base64.b64decode(s.encode())

# ===================== TCP =====================
# Receive exactly n bytes from socket (handles partial receives)
def recv_exact(sock, n):
    data = b""
    while len(data) < n:                     # Keep reading until we have n bytes
        chunk = sock.recv(n - len(data))     # Read remaining needed bytes
        if not chunk:                        # Connection closed
            return None
        data += chunk
    return data

# Send a Python object as JSON with 4-byte length prefix
def send(sock, obj):
    data = json.dumps(obj).encode()          # Convert object to JSON bytes
    sock.sendall(len(data).to_bytes(4, 'big') + data)  # Send length + data

# Receive a JSON object (reverse of send)
def recv(sock):
    header = recv_exact(sock, 4)             # Get 4-byte length prefix
    if not header:
        return None
    length = int.from_bytes(header, 'big')   # Convert bytes to integer
    data = recv_exact(sock, length)          # Read exactly that many bytes
    if not data:
        return None
    return json.loads(data.decode())         # Parse JSON back to object

# ===================== CRYPTO =====================
# Generate new RSA key pair (2048-bit)
def generate_rsa():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return priv, priv.public_key()           # Return private and public key

# Convert public key to PEM format (text) for sending
def serialize_pub(pub):
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

# Load public key from PEM bytes
def load_pub(data):
    return serialization.load_pem_public_key(data)

# AES-CBC encryption with PKCS#7 padding
def aes_encrypt(key, iv, data):
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    # PKCS#7 padding: add n bytes of value n to make length multiple of 16
    pad_len = 16 - len(data) % 16
    data += bytes([pad_len]) * pad_len
    return enc.update(data) + enc.finalize()

# AES-CBC decryption with automatic unpadding
def aes_decrypt(key, iv, data):
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    pt = dec.update(data) + dec.finalize()
    return pt[:-pt[-1]]      # Remove PKCS#7 padding (last byte tells how many)

# ===================== GLOBAL =====================
my_priv = None      # Our RSA private key
my_pub = None       # Our RSA public key
peer_pub = None     # Other party's RSA public key

pending_nonce = None  # Random nonce for RSA challenge-response

aes_key = None      # AES key for encryption (32 bytes = 256-bit)
mac_key = None      # HMAC key for authentication (32 bytes)
secure_mode = False # True after AES key exchange is verified

# ===================== RSA =====================
# Client-side: initiate RSA handshake
def rsa_initiate(sock):
    global my_priv, my_pub, pending_nonce, rsa_state

    my_priv, my_pub = generate_rsa()        # Generate ephemeral RSA keys
    pending_nonce = os.urandom(16)          # Generate 16-byte random nonce

    send(sock, {
        "type": "rsa_init",
        "pub": b64e(serialize_pub(my_pub)),  # Send our public key
        "nonce": b64e(pending_nonce)         # Send our nonce
    })

    rsa_state = RSA_WAIT                     # Wait for response
    print("[*] RSA initiated")

# Server-side: respond to RSA init request
def rsa_respond(sock, msg):
    global my_priv, my_pub, peer_pub, rsa_state

    if rsa_state != RSA_IDLE:                # Only respond if idle
        print("[!] Ignoring duplicate RSA request")
        return

    peer_pub = load_pub(b64d(msg["pub"]))    # Save peer's public key
    nonce = b64d(msg["nonce"])               # Get peer's nonce

    my_priv, my_pub = generate_rsa()         # Generate our own key pair

    # Encrypt peer's nonce with peer's public key (to prove identity)
    enc_nonce = peer_pub.encrypt(
        nonce,
        asympad.OAEP(
            mgf=asympad.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    send(sock, {
        "type": "rsa_resp",
        "pub": b64e(serialize_pub(my_pub)),   # Send our public key
        "enc_nonce": b64e(enc_nonce)          # Send encrypted nonce back
    })

    rsa_state = RSA_DONE                      # Handshake complete on our side
    print("[✓] Responded to RSA exchange")

# Client-side: finalize RSA handshake after receiving response
def rsa_finalize(msg):
    global peer_pub, rsa_state, pending_nonce

    if rsa_state != RSA_WAIT:                 # Must be waiting for response
        print("[!] Unexpected RSA response, ignoring")
        return

    peer_pub = load_pub(b64d(msg["pub"]))     # Save peer's public key
    enc_nonce = b64d(msg["enc_nonce"])        # Get encrypted nonce

    # Decrypt the nonce using our private key
    dec = my_priv.decrypt(
        enc_nonce,
        asympad.OAEP(
            mgf=asympad.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Verify they decrypted our nonce correctly (proves they have private key)
    if dec == pending_nonce:
        rsa_state = RSA_DONE
        print("[✓] RSA authentication successful")
    else:
        print("[!] RSA authentication failed")
        rsa_state = RSA_IDLE                   # Reset on failure

    pending_nonce = None

# ===================== AES =====================
# Send AES key to peer (client or server can initiate)
def send_aes(sock):
    global aes_key, mac_key

    if rsa_state != RSA_DONE:                  # Must complete RSA first
        print("[!] Do RSA first")
        return

    aes_key = os.urandom(32)                   # Generate 256-bit AES key
    mac_key = os.urandom(32)                   # Generate 256-bit HMAC key

    keys = aes_key + mac_key                   # Concatenate both keys

    # Compute HMAC of the concatenated keys (for integrity verification)
    h = hmac.HMAC(mac_key, hashes.SHA256())
    h.update(keys)
    keys_hmac = h.finalize()

    # Sign the HMAC (not the raw keys) with our RSA private key
    signature = my_priv.sign(
        keys_hmac,
        asympad.PSS(
            mgf=asympad.MGF1(hashes.SHA256()),
            salt_length=asympad.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    # Encrypt the keys with peer's RSA public key (for confidentiality)
    encrypted = peer_pub.encrypt(
        keys,
        asympad.OAEP(
            mgf=asympad.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    send(sock, {
        "type": "aes_key",
        "key": b64e(encrypted),
        "hmac": b64e(keys_hmac),
        "sig": b64e(signature)
    })

    print("[*] AES key sent with HMAC verification")

# Receive and verify AES key from peer
def recv_aes(msg):
    global aes_key, mac_key, secure_mode, rsa_state

    encrypted = b64d(msg["key"])
    received_hmac = b64d(msg["hmac"])
    signature = b64d(msg["sig"])

    # Decrypt the keys using our RSA private key
    keys = my_priv.decrypt(
        encrypted,
        asympad.OAEP(
            mgf=asympad.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    aes_key = keys[:32]     # First 32 bytes = AES key
    mac_key = keys[32:]     # Next 32 bytes = HMAC key

    # Verify HMAC of the keys (detects tampering)
    h = hmac.HMAC(mac_key, hashes.SHA256())
    h.update(keys)
    computed_hmac = h.finalize()

    if computed_hmac != received_hmac:
        print("[!] HMAC verification failed - keys tampered")
        secure_mode = False
        rsa_state = RSA_IDLE
        return

    # Verify RSA signature over the HMAC (proves sender identity)
    try:
        peer_pub.verify(
            signature,
            received_hmac,
            asympad.PSS(
                mgf=asympad.MGF1(hashes.SHA256()),
                salt_length=asympad.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        print("[✓] HMAC and signature verified - secure channel established")
        secure_mode = True    # All checks passed, now in secure mode
    except Exception as e:
        print("[!] Signature verification failed:", e)
        secure_mode = False
        rsa_state = RSA_IDLE

# ===================== SECURE =====================
# Send encrypted message using AES + HMAC
def send_secure(sock, text):
    iv = os.urandom(16)                       # Random IV for AES-CBC

    ct = aes_encrypt(aes_key, iv, text.encode())  # Encrypt the message

    # Compute HMAC over IV + ciphertext (authenticates both)
    h = hmac.HMAC(mac_key, hashes.SHA256())
    h.update(iv + ct)
    mac = h.finalize()

    send(sock, {
        "type": "secure",
        "iv": b64e(iv),
        "ct": b64e(ct),
        "mac": b64e(mac)
    })

# Receive and decrypt secure message
def recv_secure(msg):
    iv = b64d(msg["iv"])
    ct = b64d(msg["ct"])
    mac = b64d(msg["mac"])

    # Verify HMAC first (reject if tampered)
    h = hmac.HMAC(mac_key, hashes.SHA256())
    h.update(iv + ct)
    h.verify(mac)          # Raises exception if MAC doesn't match

    pt = aes_decrypt(aes_key, iv, ct)         # Decrypt the message
    print("Peer:", pt.decode())

# ===================== RECEIVER =====================
# Background thread: continuously receive and process messages
def receiver(sock):
    while True:
        msg = recv(sock)                       # Wait for next message

        if msg is None:                        # Connection closed
            print("[!] Disconnected")
            break

        try:
            t = msg["type"]                    # Message type field

            if t == "rsa_init":                # Peer initiated RSA
                rsa_respond(sock, msg)

            elif t == "rsa_resp":              # Peer responded to our RSA
                rsa_finalize(msg)

            elif t == "aes_key":               # Peer sent AES keys
                #recv_aes(msg)
                # Store current secure_mode before receiving
                was_secure = secure_mode
                # Receive and verify keys
                recv_aes(msg)
                # If verification succeeded and secure_mode wasn't already enabled
                if secure_mode and not was_secure:
                    send_aes(sock)
            elif t == "secure":                # Encrypted message
                recv_secure(msg)

            elif t == "plain":                 # Unencrypted message
                print("Peer:", msg["data"])

        except Exception as e:
            print("[ERROR]", e)

# ===================== MAIN =====================
# Main loop for sending messages
def run(sock):
    # Start receiver thread so we can send and receive simultaneously
    threading.Thread(target=receiver, args=(sock,), daemon=True).start()

    while True:
        msg = input()                          # Get user input

        if msg == "/rsa":                      # Command to start RSA
            if rsa_state == RSA_IDLE:
                rsa_initiate(sock)
            elif rsa_state == RSA_WAIT:
                print("[!] RSA already in progress")
            else:
                print("[!] RSA already completed")

        elif msg == "/aes":                    # Command to send AES key
            send_aes(sock)

        elif secure_mode:                      # If secure channel is ready
            send_secure(sock, msg)             # Send encrypted

        else:                                  # Fallback to plaintext
            send(sock, {"type": "plain", "data": msg})

# Run as server (wait for incoming connection)
def start_server():
    s = socket.socket()
    s.bind(("0.0.0.0", PORT))                 # Listen on all interfaces
    s.listen(1)

    print("Waiting...")
    conn, addr = s.accept()                   # Accept one connection
    print("Connected:", addr)

    run(conn)                                 # Start chat on that connection

# Run as client (connect to server)
def start_client(ip):
    s = socket.socket()
    s.connect((ip, PORT))                     # Connect to server IP
    run(s)

# ===================== ENTRY =====================
if __name__ == "__main__":
    import sys

    # Command-line interface: python test.py server OR python test.py client <IP>
    if sys.argv[1] == "server":
        start_server()
    else:
        start_client(sys.argv[2])