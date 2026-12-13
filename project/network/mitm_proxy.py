"""
MITM lab proxy for the CS401 cryptanalysis requirement.

IMPORTANT - scope and ethics:
This is a CONTROLLED CLASSROOM SIMULATION. It is a plain relay that the sender
is explicitly configured to connect to (sender -> proxy -> receiver), on the
three laptops the student team owns, on their own network. It performs NO real
interception: no ARP spoofing, no promiscuous capture, nothing done to a device
the team does not control. Its only purpose is to demonstrate why the
cryptographic protections (DES confidentiality + RSA signature integrity) are
needed, by showing each attack succeed with protection OFF and be detected with
protection ON. Run it only in your own lab setup.

Modes:
  PASSIVE : forward every frame unchanged, and log it. The payload stays
            encrypted, so the log shows only ciphertext -> confidentiality holds.
  MODIFY  : flip one byte of the DES ciphertext -> the receiver's signature
            check fails ("Signature invalid").
  DROP    : do not forward data frames -> receiver never gets them.
  REPLAY  : forward a frame, then forward it again -> receiver rejects the
            duplicate by sequence number.
  KEYSUB  : key substitution during the handshake. The proxy gives the sender
            ITS OWN public key instead of the receiver's (and gives the receiver
            its own key instead of the sender's). It can then unwrap the DES
            key, read the plaintext, re-encrypt + re-sign, and forward, so the
            receiver ACCEPTS the message. The only thing that reveals the attack
            is that the KEY FINGERPRINTS shown on the two screens no longer
            match. This is why public keys must be authenticated.

The mode can be changed while the proxy runs (set `proxy.mode`). PASSIVE /
MODIFY / DROP / REPLAY apply to each data frame as it passes. KEYSUB only
works if it is selected BEFORE the sender connects, because it has to act on
the handshake.
"""

import socket
import struct
import threading

from crypto import des_cipher, rsa_keyexchange, secure_message

PASSIVE = "passive"
MODIFY = "modify"
DROP = "drop"
REPLAY = "replay"
KEYSUB = "keysub"
MODES = [PASSIVE, MODIFY, DROP, REPLAY, KEYSUB]


def _hex_preview(data: bytes, n: int = 24) -> str:
    """First n bytes as hex - what an eavesdropper actually sees."""
    return data[:n].hex(" ") + (" ..." if len(data) > n else "")


def body_offset(frame: bytes) -> int:
    """Offset of the DES ciphertext (IV + body) inside a full frame
    (outer length included). Layout, from secure_message.build_message:
      [4 total][4 hlen][header][4 klen][enc_key][4 blen][body][4 slen][sig]"""
    off = 4
    (hlen,) = struct.unpack(">I", frame[off:off + 4]); off += 4 + hlen
    (klen,) = struct.unpack(">I", frame[off:off + 4]); off += 4 + klen
    return off + 4  # skip the body length field


class MitmProxy:
    def __init__(self, receiver_host: str, receiver_port: int = 12347,
                 listen_port: int = 9999, mode: str = PASSIVE,
                 on_observe=None):
        self.receiver_host = receiver_host
        self.receiver_port = receiver_port
        self.listen_port = listen_port
        self.mode = mode
        # on_observe(direction, raw_bytes, note) - the GUI/CLI log hook.
        # direction is one of: "recv->send", "send->recv", "attack",
        # "stolen" (KEYSUB plaintext), "error".
        self.on_observe = on_observe or (lambda direction, raw, note: None)
        self._server = None
        self._running = False
        # The attacker's own key pairs, used only in KEYSUB mode.
        self._fake_recv_priv = self._fake_recv_pub = None
        self._fake_send_priv = self._fake_send_pub = None
        # Live KEYSUB session state, so the attacker can INJECT their own
        # forged message straight to the receiver (independent of the sender).
        self._ks_upstream = None     # socket to the real receiver
        self._ks_recv_pub = None     # real receiver's public key
        self._ks_seq = 0             # highest sequence number seen so far
        self._ks_lock = threading.Lock()
        self.corrupt_once = False    # PASSIVE: corrupt only the next message

    # ---------------------------------------------------------------- I/O
    def _recv_exactly(self, sock, n):
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError
            buf += chunk
        return buf

    def _recv_frame_raw(self, sock):
        length_bytes = self._recv_exactly(sock, 4)
        (length,) = struct.unpack(">I", length_bytes)
        body = self._recv_exactly(sock, length)
        return length_bytes + body  # full frame incl. outer length

    @staticmethod
    def _pem_frame(public_key) -> bytes:
        pem = rsa_keyexchange.export_public_key(public_key)
        return struct.pack(">I", len(pem)) + pem

    # ---------------------------------------------------------- lifecycle
    def start(self, background=True):
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("0.0.0.0", self.listen_port))
        self._server.listen(1)
        self._running = True
        if background:
            threading.Thread(target=self._accept_loop, daemon=True).start()
        else:
            self._accept_loop()

    def stop(self):
        self._running = False
        if self._server:
            self._server.close()

    def _accept_loop(self):
        while self._running:
            try:
                client, _ = self._server.accept()
            except OSError:
                break
            threading.Thread(target=self._bridge, args=(client,),
                             daemon=True).start()

    def _ensure_fake_keys(self):
        if self._fake_recv_priv is None:
            self._fake_recv_priv, self._fake_recv_pub = \
                rsa_keyexchange.generate_rsa_keypair(2048)
            self._fake_send_priv, self._fake_send_pub = \
                rsa_keyexchange.generate_rsa_keypair(2048)

    # ------------------------------------------------------------- bridge
    def _bridge(self, client):
        """client = the sender. Open a connection to the real receiver and
        shuttle frames between them, applying the chosen attack mode."""
        self.on_observe("recv->send", b"", "A sender connected to the attacker.")
        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            upstream.connect((self.receiver_host, self.receiver_port))
        except OSError as e:
            # Can't reach the real receiver -> still READ the sender's messages
            # by impersonating the receiver (the sender is pointed at us anyway).
            self.on_observe("error", b"", f"cannot reach the real receiver ({e}); "
                            "reading the messages here instead.")
            self._fake_receiver(client)
            return

        keysub = self.mode == KEYSUB  # decided once, at handshake time
        real_recv_pub = real_send_pub = None
        try:
            # --- Handshake step 1: receiver -> sender (receiver public key).
            frame = self._recv_frame_raw(upstream)
            real_recv_pub = rsa_keyexchange.import_public_key(frame[4:])
            if keysub:
                self._ensure_fake_keys()
                client.sendall(self._pem_frame(self._fake_recv_pub))
                self.on_observe("attack", frame,
                                "KEYSUB: replaced receiver's public key "
                                f"{rsa_keyexchange.key_fingerprint(real_recv_pub)} "
                                "with attacker key "
                                f"{rsa_keyexchange.key_fingerprint(self._fake_recv_pub)}")
            else:
                client.sendall(frame)
                self.on_observe("recv->send", frame,
                                "handshake: receiver public key "
                                f"{rsa_keyexchange.key_fingerprint(real_recv_pub)}")

            # --- Handshake step 2: sender -> receiver (sender public key).
            frame = self._recv_frame_raw(client)
            real_send_pub = rsa_keyexchange.import_public_key(frame[4:])
            if keysub:
                upstream.sendall(self._pem_frame(self._fake_send_pub))
                self.on_observe("attack", frame,
                                "KEYSUB: replaced sender's public key "
                                f"{rsa_keyexchange.key_fingerprint(real_send_pub)} "
                                "with attacker key "
                                f"{rsa_keyexchange.key_fingerprint(self._fake_send_pub)}")
            else:
                upstream.sendall(frame)
                self.on_observe("send->recv", frame,
                                "handshake: sender public key "
                                f"{rsa_keyexchange.key_fingerprint(real_send_pub)}")

            if keysub:
                # Remember this live session so inject_message() can forge
                # messages to the receiver on its own.
                self._ks_upstream = upstream
                self._ks_recv_pub = real_recv_pub

            # Anything else the receiver sends back: pass through.
            threading.Thread(target=self._pass_through,
                             args=(upstream, client, "recv->send"),
                             daemon=True).start()

            # --- Data frames: sender -> receiver. Attacks are applied here.
            msg_index = 0
            while self._running:
                frame = self._recv_frame_raw(client)
                msg_index += 1
                body_start = body_offset(frame)
                self.on_observe(
                    "send->recv", frame,
                    f"data msg #{msg_index}, {len(frame)} bytes. Ciphertext: "
                    f"{_hex_preview(frame[body_start + 8:])}")

                if keysub:
                    upstream.sendall(self._keysub_forward(frame, real_recv_pub))
                    continue

                mode = self.mode  # read once; GUI may change it at any time
                if mode == MODIFY:
                    tampered = bytearray(frame)
                    pos = body_start + 8 + 3  # inside the 1st ciphertext block
                    tampered[pos] ^= 0xFF
                    upstream.sendall(bytes(tampered))
                    self.on_observe("attack", frame,
                                    "MODIFIED: flipped one ciphertext byte, "
                                    "then forwarded")
                elif mode == DROP:
                    self.on_observe("attack", frame, "DROPPED: not forwarded")
                elif mode == REPLAY:
                    upstream.sendall(frame)
                    upstream.sendall(frame)  # send twice
                    self.on_observe("attack", frame, "REPLAYED: forwarded twice")
                elif self.corrupt_once:
                    # One-shot "tampering test" button from the Passive panel:
                    # corrupt just this message so the receiver rejects it.
                    self.corrupt_once = False
                    tampered = bytearray(frame)
                    tampered[body_start + 8 + 3] ^= 0xFF
                    upstream.sendall(bytes(tampered))
                    self.on_observe("attack", frame,
                                    "CORRUPTED one message -> receiver will "
                                    "reject it (Signature invalid)")
                else:  # PASSIVE (or KEYSUB selected after the handshake)
                    upstream.sendall(frame)
        except (ConnectionError, OSError, ValueError, IndexError, struct.error):
            pass
        finally:
            with self._ks_lock:
                if self._ks_upstream is upstream:
                    self._ks_upstream = None
                    self._ks_recv_pub = None
            client.close()
            upstream.close()

    def _keysub_forward(self, frame: bytes, real_recv_pub) -> bytes:
        """Unwrap the DES key with the attacker's key, read the plaintext,
        then re-wrap for the real receiver and re-sign with the attacker's
        fake 'sender' key so the receiver accepts it."""
        parsed = secure_message.parse_message(frame[4:])
        header = parsed["header"]
        des_key = rsa_keyexchange.decrypt_des_key(parsed["enc_key"],
                                                  self._fake_recv_priv)
        payload = des_cipher.decrypt_cbc(parsed["body"], des_key)
        if header.get("kind") == secure_message.KIND_TEXT:
            note = ("KEYSUB: stolen DES key " + des_key.hex() +
                    " -> plaintext: " + repr(payload.decode("utf-8", "replace")))
        else:
            note = (f"KEYSUB: stolen DES key {des_key.hex()} -> decrypted "
                    f"{header.get('kind')} message, {len(payload)} bytes")
        self.on_observe("stolen", payload, note)
        with self._ks_lock:                       # track seq for injection
            self._ks_seq = max(self._ks_seq, header.get("seq", 0))
        return secure_message.build_message(
            payload, header.get("kind", secure_message.KIND_TEXT), des_key,
            real_recv_pub, self._fake_send_priv, header.get("seq", 0))

    def inject_message(self, payload: bytes, kind: str = "text") -> bool:
        """ACTIVE attack: forge a brand-new message FROM the attacker and send
        it to the receiver as if it came from the real sender. Only works in
        KEYSUB mode once a sender has connected (then the attacker holds the
        keys the receiver trusts). Returns True if it was sent."""
        with self._ks_lock:
            upstream, recv_pub = self._ks_upstream, self._ks_recv_pub
            if upstream is None or recv_pub is None:
                self.on_observe("error", b"",
                                "Cannot inject yet: start the Active (keysub) "
                                "attack and have the Sender connect first.")
                return False
            self._ks_seq += 1
            seq = self._ks_seq
        des_key = des_cipher.generate_des_key()
        frame = secure_message.build_message(payload, kind, des_key, recv_pub,
                                             self._fake_send_priv, seq)
        try:
            upstream.sendall(frame)
        except OSError as e:
            self.on_observe("error", b"", f"Inject failed: {e}")
            return False
        if kind == secure_message.KIND_TEXT:
            self.on_observe("attack", frame,
                            f"INJECTED my own text (seq={seq}): "
                            f"{payload.decode('utf-8', 'replace')!r}")
        else:
            self.on_observe("attack", frame,
                            f"INJECTED my own voice (seq={seq}), "
                            f"{len(payload):,} bytes")
        return True

    def _fake_receiver(self, client):
        """Read-only fallback: the attacker pretends to BE the receiver, so it
        reads every message the sender sends (the sender encrypted the DES key
        with our key, so we can decrypt). Used when the real receiver can't be
        reached - the attacker still shows the secret messages."""
        self._ensure_fake_keys()
        try:
            # Handshake: send our key (as if we were the receiver), read theirs.
            client.sendall(self._pem_frame(self._fake_recv_pub))
            self._recv_frame_raw(client)                       # sender's public key
            self.on_observe("attack", b"", "Impersonating the receiver - the sender "
                            "is talking to the attacker and will NOT notice unless it "
                            "checks the key fingerprint.")
            msg_index = 0
            while self._running:
                frame = self._recv_frame_raw(client)
                msg_index += 1
                parsed = secure_message.parse_message(frame[4:])
                header = parsed["header"]
                body_start = body_offset(frame)
                self.on_observe("send->recv", frame,
                                f"data msg #{msg_index}, {len(frame)} bytes. Ciphertext: "
                                f"{_hex_preview(frame[body_start + 8:])}")
                des_key = rsa_keyexchange.decrypt_des_key(parsed["enc_key"],
                                                          self._fake_recv_priv)
                payload = des_cipher.decrypt_cbc(parsed["body"], des_key)
                if header.get("kind") == secure_message.KIND_TEXT:
                    self.on_observe("stolen", payload,
                                    "READ the message: "
                                    + repr(payload.decode("utf-8", "replace")))
                else:
                    self.on_observe("stolen", payload,
                                    f"READ a {header.get('kind')} message, "
                                    f"{len(payload):,} bytes (press Play real voice).")
        except (ConnectionError, OSError, ValueError, struct.error, IndexError):
            pass
        finally:
            client.close()

    def _pass_through(self, src, dst, label):
        try:
            while self._running:
                frame = self._recv_frame_raw(src)
                self.on_observe(label, frame, f"{len(frame)} bytes")
                dst.sendall(frame)
        except (ConnectionError, OSError):
            pass


if __name__ == "__main__":
    import sys
    recv_host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    mode = sys.argv[2] if len(sys.argv) > 2 else PASSIVE
    if mode not in MODES:
        sys.exit(f"mode must be one of {MODES}")

    def observe(direction, raw, note):
        print(f"[{direction}] {note}")

    p = MitmProxy(recv_host, mode=mode, on_observe=observe)
    print(f"MITM lab proxy on :9999 -> receiver {recv_host}:12347, mode={mode}")
    print("Point the SENDER at this machine's IP, port 9999.")
    try:
        p.start(background=False)
    except KeyboardInterrupt:
        p.stop()
