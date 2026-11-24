"""
Receiver (server) side networking for CS401.

Flow:
  1. Bind to 0.0.0.0:12347 and listen.
  2. On connect: send our public key, receive the sender's public key.
     The sender key's fingerprint is reported to the GUI so the two users can
     compare it out-of-band (this is how key substitution is detected).
  3. For each frame: verify signature, reject replays, decrypt, and hand the
     payload to a callback (the GUI shows/plays it; the CLI prints it).

If verification fails, the message is rejected and the reason is reported --
this is what the active-attack demo relies on.

Replay protection has two parts:
  * Per connection: the sequence number must strictly increase
    (catches the MITM forwarding the same frame twice).
  * Across connections: we remember a SHA-256 digest of every accepted
    signature, so a frame captured earlier cannot be replayed on a NEW
    connection either. (State is per connection so that an honest sender who
    reconnects - and restarts at seq 1 - is NOT wrongly rejected.)
"""

import hashlib
import socket
import struct
import threading

from crypto import rsa_keyexchange, secure_message
from network import protocol


class ReceiverServer:
    def __init__(self, on_message=None, on_rejected=None, on_handshake=None,
                 port: int = 12347):
        self.port = port
        self.on_message = on_message or (lambda payload, header: None)
        self.on_rejected = on_rejected or (lambda reason, header: None)
        # on_handshake(sender_fingerprint, peer_address) after each new connection
        self.on_handshake = on_handshake or (lambda fp, addr: None)
        self.my_priv, self.my_pub = rsa_keyexchange.generate_rsa_keypair(2048)
        self.sender_pub = None          # key of the most recent sender (for display)
        self._seen_sigs = set()         # digests of accepted signatures (replay guard)
        self._lock = threading.Lock()
        self._server = None
        self._running = False

    def public_fingerprint(self):
        return rsa_keyexchange.key_fingerprint(self.my_pub)

    def start(self, background=True):
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("0.0.0.0", self.port))
        self._server.listen(1)
        self._running = True
        if background:
            threading.Thread(target=self._accept_loop, daemon=True).start()
        else:
            self._accept_loop()

    def _accept_loop(self):
        while self._running:
            try:
                conn, addr = self._server.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, addr),
                             daemon=True).start()

    def _handle(self, conn, addr):
        try:
            # Handshake: send our public key, then read the sender's.
            my_pem = rsa_keyexchange.export_public_key(self.my_pub)
            protocol.send_frame(conn, struct.pack(">I", len(my_pem)) + my_pem)
            sender_pem = protocol.recv_frame(conn)
            sender_pub = rsa_keyexchange.import_public_key(sender_pem)
            self.sender_pub = sender_pub
            self.on_handshake(rsa_keyexchange.key_fingerprint(sender_pub), addr)

            last_seq = -1  # per-connection: a new session starts fresh
            while self._running:
                frame = protocol.recv_frame(conn)
                header = {}
                try:
                    parsed = secure_message.parse_message(frame)
                    header = parsed["header"]
                    payload = secure_message.open_message(
                        parsed, self.my_priv, sender_pub, last_seq)
                    # Cross-connection replay guard (signature already verified).
                    digest = hashlib.sha256(parsed["signature"]).digest()
                    with self._lock:
                        if digest in self._seen_sigs:
                            raise secure_message.VerificationError(
                                "Replay detected - this exact message was "
                                "already accepted earlier")
                        self._seen_sigs.add(digest)
                    last_seq = header.get("seq", last_seq)
                    self.on_message(payload, header)
                except secure_message.VerificationError as e:
                    self.on_rejected(str(e), header)
                except Exception as e:  # malformed/corrupted frame
                    self.on_rejected(f"Corrupted frame: {e}", header)
        except (ConnectionError, OSError, ValueError):
            pass
        finally:
            conn.close()

    def stop(self):
        self._running = False
        if self._server:
            self._server.close()


if __name__ == "__main__":
    def show(payload, header):
        kind = header.get("kind")
        if kind == secure_message.KIND_TEXT:
            print(f"[ACCEPTED seq={header['seq']}] text: {payload.decode('utf-8', 'replace')}")
        else:
            print(f"[ACCEPTED seq={header['seq']}] {kind}: {len(payload)} bytes")

    def reject(reason, header):
        print(f"[REJECTED seq={header.get('seq')}] {reason}")

    def hello(fp, addr):
        print(f"Sender connected from {addr[0]}. Sender key fingerprint: {fp}")
        print("  -> compare with the fingerprint shown on the Sender's screen.")

    srv = ReceiverServer(on_message=show, on_rejected=reject, on_handshake=hello)
    print(f"Receiver key fingerprint: {srv.public_fingerprint()}")
    print("Listening on 0.0.0.0:12347 ... Ctrl+C to stop.")
    try:
        srv.start(background=False)
    except KeyboardInterrupt:
        srv.stop()
