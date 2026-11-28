"""
Sender (client) side networking for CS401.

Flow:
  1. Connect to the receiver (or to the MITM proxy, if the demo routes through it).
  2. Handshake: receive the receiver's public key, send our own public key.
  3. For each message: build a secure frame (DES body + RSA-wrapped key +
     signature) and send it.

The sender keeps an incrementing sequence number so the receiver can reject
replays.

Two fingerprints matter for detecting key substitution:
  * receiver_fingerprint() - the receiver key WE received. Must equal the
    fingerprint printed on the Receiver's own screen.
  * my_fingerprint()       - our own key. Must equal the "sender fingerprint"
    the Receiver's screen shows.

This is a library module: the GUI imports SenderSession. A tiny CLI at the
bottom lets you test from a terminal without the GUI.
"""

import socket
import struct

from crypto import des_cipher, rsa_keyexchange, secure_message
from network import protocol


class SenderSession:
    def __init__(self, weak_key_bits: int = 0):
        self.sock = None
        self.receiver_pub = None
        self.my_priv, self.my_pub = rsa_keyexchange.generate_rsa_keypair(2048)
        self.seq = 0
        # weak_key_bits > 0 switches on the DEMO weak-key mode, so the attacker
        # can brute-force the DES key live. 0 = normal, secure 64-bit key.
        self.weak_key_bits = weak_key_bits

    def my_fingerprint(self):
        return rsa_keyexchange.key_fingerprint(self.my_pub)

    def receiver_fingerprint(self):
        return rsa_keyexchange.key_fingerprint(self.receiver_pub)

    def connect(self, host: str, port: int = 12347, timeout: float = 10.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(None)  # blocking from here on (large voice frames)
        # Handshake: receiver sends its public key first.
        recv_pub_pem = protocol.recv_frame(self.sock)
        self.receiver_pub = rsa_keyexchange.import_public_key(recv_pub_pem)
        # We send ours (so the receiver can verify our signatures).
        my_pub_pem = rsa_keyexchange.export_public_key(self.my_pub)
        protocol.send_frame(self.sock, struct.pack(">I", len(my_pub_pem)) + my_pub_pem)
        self.seq = 0  # new session -> sequence numbers restart
        return self.receiver_fingerprint()

    def send(self, payload: bytes, kind: str = secure_message.KIND_TEXT) -> int:
        """Encrypt + sign + send one message. Returns the frame size in bytes."""
        self.seq += 1
        if self.weak_key_bits:
            des_key = des_cipher.generate_weak_des_key(self.weak_key_bits)  # DEMO
        else:
            des_key = des_cipher.generate_des_key()  # fresh secure session key
        frame = secure_message.build_message(
            payload, kind, des_key, self.receiver_pub, self.my_priv, self.seq)
        protocol.send_frame(self.sock, frame)
        return len(frame)

    def close(self):
        if self.sock:
            self.sock.close()
            self.sock = None


if __name__ == "__main__":
    import sys
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 12347
    s = SenderSession()
    fp = s.connect(host, port)
    print(f"Connected. Receiver key fingerprint: {fp}")
    print(f"My (sender) key fingerprint:      {s.my_fingerprint()}")
    s.send(b"Hello from the sender CLI.", secure_message.KIND_TEXT)
    print("Sent one text message.")
    s.close()
