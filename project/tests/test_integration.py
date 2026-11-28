"""
Integration tests: real TCP sockets on localhost.

Covers the clean path and each MITM mode. Run:
    python -m unittest tests.test_integration -v
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto import rsa_keyexchange, secure_message
from network.receiver import ReceiverServer
from network.sender import SenderSession
from network.mitm_proxy import MitmProxy, PASSIVE, MODIFY, DROP, REPLAY, KEYSUB


def make_receiver(port):
    accepted, rejected = [], []
    srv = ReceiverServer(
        on_message=lambda p, h: accepted.append((p, h)),
        on_rejected=lambda r, h: rejected.append((r, h)),
        port=port)
    srv.start(background=True)
    time.sleep(0.2)
    return srv, accepted, rejected


class TestIntegration(unittest.TestCase):
    def test_clean_path(self):
        srv, accepted, rejected = make_receiver(12360)
        s = SenderSession(); s.connect("127.0.0.1", 12360); time.sleep(0.2)
        s.send(b"hello world", secure_message.KIND_TEXT)
        time.sleep(0.3)
        s.close(); srv.stop()
        self.assertEqual(len(accepted), 1)
        self.assertEqual(accepted[0][0], b"hello world")
        self.assertEqual(len(rejected), 0)

    def test_mitm_passive_still_delivers(self):
        srv, accepted, rejected = make_receiver(12361)
        observed = []
        p = MitmProxy("127.0.0.1", 12361, listen_port=9991, mode=PASSIVE,
                      on_observe=lambda d, r, n: observed.append((d, n)))
        p.start(background=True); time.sleep(0.2)
        s = SenderSession(); s.connect("127.0.0.1", 9991); time.sleep(0.2)
        s.send(b"intercepted but encrypted", secure_message.KIND_TEXT)
        time.sleep(0.4)
        s.close(); p.stop(); srv.stop()
        # Passive: message still delivered, and the proxy saw ciphertext frames.
        self.assertEqual(len(accepted), 1)
        self.assertTrue(any(d == "send->recv" for d, _ in observed))

    def test_mitm_modify_is_rejected(self):
        srv, accepted, rejected = make_receiver(12362)
        p = MitmProxy("127.0.0.1", 12362, listen_port=9992, mode=MODIFY)
        p.start(background=True); time.sleep(0.2)
        s = SenderSession(); s.connect("127.0.0.1", 9992); time.sleep(0.2)
        s.send(b"please pay invoice", secure_message.KIND_TEXT)
        time.sleep(0.4)
        s.close(); p.stop(); srv.stop()
        self.assertEqual(len(accepted), 0)
        self.assertEqual(len(rejected), 1)
        self.assertIn("Signature invalid", rejected[0][0])

    def test_mitm_replay_is_rejected(self):
        srv, accepted, rejected = make_receiver(12363)
        p = MitmProxy("127.0.0.1", 12363, listen_port=9993, mode=REPLAY)
        p.start(background=True); time.sleep(0.2)
        s = SenderSession(); s.connect("127.0.0.1", 9993); time.sleep(0.2)
        s.send(b"transfer 100", secure_message.KIND_TEXT)
        time.sleep(0.4)
        s.close(); p.stop(); srv.stop()
        # First copy accepted, the replayed duplicate rejected.
        self.assertEqual(len(accepted), 1)
        self.assertEqual(len(rejected), 1)
        self.assertIn("Replay", rejected[0][0])

    def test_mitm_drop_delivers_nothing(self):
        srv, accepted, rejected = make_receiver(12364)
        p = MitmProxy("127.0.0.1", 12364, listen_port=9994, mode=DROP)
        p.start(background=True); time.sleep(0.2)
        s = SenderSession(); s.connect("127.0.0.1", 9994); time.sleep(0.2)
        s.send(b"you will never see this", secure_message.KIND_TEXT)
        time.sleep(0.4)
        s.close(); p.stop(); srv.stop()
        self.assertEqual(len(accepted), 0)

    def test_reconnect_is_not_mistaken_for_replay(self):
        """An honest sender that reconnects restarts at seq=1. That must be
        ACCEPTED (regression test: seq state used to be shared across
        connections, so every message after a reconnect was rejected)."""
        srv, accepted, rejected = make_receiver(12365)
        for text in (b"first session", b"second session"):
            s = SenderSession(); s.connect("127.0.0.1", 12365); time.sleep(0.2)
            s.send(text, secure_message.KIND_TEXT); time.sleep(0.3)
            s.close(); time.sleep(0.1)
        srv.stop()
        self.assertEqual([p for p, _ in accepted], [b"first session", b"second session"])
        self.assertEqual(len(rejected), 0)

    def test_replay_on_a_new_connection_is_rejected(self):
        """An attacker who captured a frame and replays it later on a brand-new
        connection (re-sending the sender's real public key) is caught."""
        import socket, struct
        from network import protocol
        from crypto import rsa_keyexchange
        srv, accepted, rejected = make_receiver(12366)
        captured = []
        p = MitmProxy("127.0.0.1", 12366, listen_port=9996, mode=PASSIVE,
                      on_observe=lambda d, r, n: captured.append((d, r)))
        p.start(background=True); time.sleep(0.2)
        s = SenderSession(); s.connect("127.0.0.1", 9996); time.sleep(0.2)
        s.send(b"pay 100", secure_message.KIND_TEXT); time.sleep(0.4)
        sender_pem = rsa_keyexchange.export_public_key(s.my_pub)
        s.close(); p.stop()
        data_frame = [r for d, r in captured if d == "send->recv"][-1]
        # New connection straight to the receiver, replaying the old frame.
        c = socket.create_connection(("127.0.0.1", 12366))
        protocol.recv_frame(c)
        c.sendall(struct.pack(">I", len(sender_pem)) + sender_pem)
        c.sendall(data_frame); time.sleep(0.4)
        c.close(); srv.stop()
        self.assertEqual(len(accepted), 1)
        self.assertEqual(len(rejected), 1)
        self.assertIn("Replay", rejected[0][0])

    def test_mitm_key_substitution_detected_by_fingerprints(self):
        """KEYSUB: the attacker swaps both public keys at the handshake.
        Without a fingerprint check the attack SUCCEEDS (attacker reads the
        plaintext and the receiver still accepts). The defence is that the
        fingerprints on the two screens no longer match."""
        srv, accepted, rejected = make_receiver(12367)
        stolen = []
        p = MitmProxy("127.0.0.1", 12367, listen_port=9997, mode=KEYSUB,
                      on_observe=lambda d, r, n: stolen.append(r) if d == "stolen" else None)
        p.start(background=True); time.sleep(0.2)
        s = SenderSession(); recv_fp_seen_by_sender = s.connect("127.0.0.1", 9997)
        time.sleep(0.3)
        s.send(b"meet at 5pm", secure_message.KIND_TEXT); time.sleep(0.5)
        sender_fp_seen_by_receiver = rsa_keyexchange.key_fingerprint(srv.sender_pub)
        s.close(); p.stop(); srv.stop()
        # Attack works at the crypto level ...
        self.assertEqual(stolen, [b"meet at 5pm"])
        self.assertEqual(len(accepted), 1)
        # ... but both fingerprint checks expose it.
        self.assertNotEqual(recv_fp_seen_by_sender, srv.public_fingerprint())
        self.assertNotEqual(sender_fp_seen_by_receiver, s.my_fingerprint())

    def test_passive_fingerprints_match(self):
        """Control case for KEYSUB: through a passive proxy, the fingerprints
        on both screens DO match."""
        srv, accepted, rejected = make_receiver(12368)
        p = MitmProxy("127.0.0.1", 12368, listen_port=9998, mode=PASSIVE)
        p.start(background=True); time.sleep(0.2)
        s = SenderSession(); fp = s.connect("127.0.0.1", 9998); time.sleep(0.3)
        sender_fp_seen_by_receiver = rsa_keyexchange.key_fingerprint(srv.sender_pub)
        s.close(); p.stop(); srv.stop()
        self.assertEqual(fp, srv.public_fingerprint())
        self.assertEqual(sender_fp_seen_by_receiver, s.my_fingerprint())

    def test_voice_message_one_minute_through_proxy(self):
        """A 60 s, 16 kHz, 16-bit mono WAV (synthetic tone - no microphone
        needed) goes through the passive proxy and arrives byte-identical."""
        try:
            import numpy as np
            import audio_util
            t = np.arange(16000 * 60) / 16000.0
            samples = (8000 * np.sin(2 * np.pi * 440 * t)).astype(np.int16)
            wav = audio_util.samples_to_wav_bytes(samples)
        except Exception as e:
            self.skipTest(f"numpy/soundfile not available: {e}")
        srv, accepted, rejected = make_receiver(12369)
        p = MitmProxy("127.0.0.1", 12369, listen_port=9990, mode=PASSIVE)
        p.start(background=True); time.sleep(0.2)
        s = SenderSession(); s.connect("127.0.0.1", 9990); time.sleep(0.2)
        s.send(wav, secure_message.KIND_VOICE)
        for _ in range(50):  # wait up to 5 s for the ~1.9 MB frame
            if accepted or rejected:
                break
            time.sleep(0.1)
        s.close(); p.stop(); srv.stop()
        self.assertEqual(len(accepted), 1)
        self.assertEqual(accepted[0][0], wav)
        self.assertAlmostEqual(audio_util.wav_duration_seconds(accepted[0][0]), 60.0, places=1)
    def test_active_attacker_injects_own_message(self):
        """ACTIVE attack: in keysub mode the attacker forges its OWN message to
        the receiver, which accepts it as genuine (because the keys were
        substituted). This is the strongest 'why key authentication matters'."""
        srv, accepted, rejected = make_receiver(12371)
        p = MitmProxy("127.0.0.1", 12371, listen_port=9971, mode=KEYSUB)
        p.start(background=True); time.sleep(0.2)
        s = SenderSession(); s.connect("127.0.0.1", 9971); time.sleep(0.3)
        s.send(b"pay the invoice", secure_message.KIND_TEXT); time.sleep(0.3)
        ok = p.inject_message(b"PAY THE ATTACKER INSTEAD", secure_message.KIND_TEXT)
        for _ in range(30):                      # wait until both arrive
            if len(accepted) >= 2:
                break
            time.sleep(0.1)
        s.close(); p.stop(); srv.stop()
        self.assertTrue(ok)
        payloads = [pl for pl, _ in accepted]
        self.assertIn(b"pay the invoice", payloads)            # the real one
        self.assertIn(b"PAY THE ATTACKER INSTEAD", payloads)   # the forged one

    def test_inject_without_keysub_is_refused(self):
        """inject_message only works once a keysub session is live; otherwise it
        safely refuses instead of sending anything."""
        p = MitmProxy("127.0.0.1", 12372, listen_port=9972, mode=PASSIVE)
        self.assertFalse(p.inject_message(b"hi", secure_message.KIND_TEXT))

    def test_corrupt_once_is_rejected(self):
        """Passive panel 'Corrupt next message' flips one byte of the next
        frame only, so the receiver rejects it for a bad signature."""
        srv, accepted, rejected = make_receiver(12373)
        p = MitmProxy("127.0.0.1", 12373, listen_port=9973, mode=PASSIVE)
        p.start(background=True); time.sleep(0.2)
        s = SenderSession(); s.connect("127.0.0.1", 9973); time.sleep(0.2)
        p.corrupt_once = True
        s.send(b"first - corrupted", secure_message.KIND_TEXT); time.sleep(0.3)
        s.send(b"second - clean", secure_message.KIND_TEXT)
        for _ in range(30):                      # wait for both to be processed
            if len(accepted) + len(rejected) >= 2:
                break
            time.sleep(0.1)
        s.close(); p.stop(); srv.stop()
        self.assertEqual(len(rejected), 1)
        self.assertIn("Signature invalid", rejected[0][0])
        self.assertEqual([pl for pl, _ in accepted], [b"second - clean"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
