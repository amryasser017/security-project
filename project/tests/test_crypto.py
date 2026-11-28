"""
Unit tests for the CS401 crypto core.

Rubric requires >= 5 unit-test cases with clear results. These cover the
happy paths AND the security properties (tampering and replay are rejected).
Run from the project/ folder:   python -m pytest tests/ -v
or:                             python -m unittest discover tests
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto import des_cipher, rsa_keyexchange, secure_message


class TestDES(unittest.TestCase):
    def test_1_des_roundtrip_text(self):
        """Case 1: DES-CBC encrypt then decrypt returns the original text."""
        key = des_cipher.generate_des_key()
        msg = b"Hello CS401, this is a secret message."
        blob = des_cipher.encrypt_cbc(msg, key)
        self.assertEqual(des_cipher.decrypt_cbc(blob, key), msg)

    def test_2_des_ciphertext_differs_from_plaintext(self):
        """Case 2: ciphertext must not equal plaintext, and must be longer
        (IV + padding)."""
        key = des_cipher.generate_des_key()
        msg = b"A" * 16
        blob = des_cipher.encrypt_cbc(msg, key)
        self.assertNotEqual(blob, msg)
        self.assertGreater(len(blob), len(msg))

    def test_3_cbc_hides_repeating_blocks(self):
        """Case 3: with CBC, repeating plaintext blocks do not produce
        repeating ciphertext blocks (unlike ECB). This is the basis of the
        pattern-attack demo."""
        key = des_cipher.generate_des_key()
        msg = b"BLOCKAAA" * 4  # four identical 8-byte blocks
        cbc = des_cipher.encrypt_cbc(msg, key)[8:]  # drop IV
        ecb = des_cipher.encrypt_ecb(msg, key)
        cbc_blocks = {cbc[i:i + 8] for i in range(0, 32, 8)}
        ecb_blocks = {ecb[i:i + 8] for i in range(0, 32, 8)}
        self.assertEqual(len(ecb_blocks), 1)       # ECB leaks: all blocks same
        self.assertGreater(len(cbc_blocks), 1)      # CBC hides the pattern


class TestRSA(unittest.TestCase):
    def test_4_rsa_key_transport(self):
        """Case 4: a DES key encrypted with the receiver's public key is
        recovered with the receiver's private key."""
        priv, pub = rsa_keyexchange.generate_rsa_keypair(2048)
        des_key = des_cipher.generate_des_key()
        enc = rsa_keyexchange.encrypt_des_key(des_key, pub)
        self.assertEqual(rsa_keyexchange.decrypt_des_key(enc, priv), des_key)

    def test_5_signature_valid_and_detects_tampering(self):
        """Case 5: a valid signature verifies; flipping one byte fails."""
        priv, pub = rsa_keyexchange.generate_rsa_keypair(2048)
        data = b"authentic payload"
        sig = rsa_keyexchange.sign(data, priv)
        self.assertTrue(rsa_keyexchange.verify(data, sig, pub))
        self.assertFalse(rsa_keyexchange.verify(data + b"x", sig, pub))


class TestSecureMessage(unittest.TestCase):
    def setUp(self):
        self.recv_priv, self.recv_pub = rsa_keyexchange.generate_rsa_keypair(2048)
        self.send_priv, self.send_pub = rsa_keyexchange.generate_rsa_keypair(2048)
        self.des_key = des_cipher.generate_des_key()

    def _wrap(self, payload, seq=1, kind=secure_message.KIND_TEXT):
        frame = secure_message.build_message(
            payload, kind, self.des_key, self.recv_pub, self.send_priv, seq)
        import struct
        (total,) = struct.unpack(">I", frame[:4])
        return secure_message.parse_message(frame[4:4 + total])

    def test_6_full_pipeline_roundtrip(self):
        """Case 6: end-to-end build -> parse -> open returns the payload."""
        payload = b"voice-or-text bytes here"
        parsed = self._wrap(payload, seq=1)
        out = secure_message.open_message(parsed, self.recv_priv, self.send_pub, last_seq=0)
        self.assertEqual(out, payload)

    def test_7_modification_attack_rejected(self):
        """Case 7 (active attack): modifying the ciphertext body makes the
        signature check fail."""
        parsed = self._wrap(b"transfer approved", seq=1)
        # Attacker flips a byte in the body; receiver re-derives the signed
        # region from the bytes it actually received.
        parsed["body"] = parsed["body"][:-1] + bytes([parsed["body"][-1] ^ 0xFF])
        parsed["signed_region"] = (
            parsed["header_bytes"] + b"\x00" + parsed["enc_key"] + parsed["body"])
        with self.assertRaises(secure_message.VerificationError):
            secure_message.open_message(parsed, self.recv_priv, self.send_pub, last_seq=0)

    def test_8_replay_attack_rejected(self):
        """Case 8 (active attack): re-sending a message with an old seq number
        is rejected."""
        parsed = self._wrap(b"same message", seq=5)
        secure_message.open_message(parsed, self.recv_priv, self.send_pub, last_seq=4)
        with self.assertRaises(secure_message.VerificationError):
            # replay: last_seq is now 5, so seq 5 must be refused
            secure_message.open_message(parsed, self.recv_priv, self.send_pub, last_seq=5)

    def test_10_tampered_encrypted_key_rejected(self):
        """Case 10 (active attack): swapping the RSA-wrapped DES key for one
        the attacker chose is caught, because enc_key is inside the signed
        region."""
        parsed = self._wrap(b"secret", seq=1)
        attacker_key = rsa_keyexchange.encrypt_des_key(b"ATTACKER", self.recv_pub)
        parsed["enc_key"] = attacker_key
        parsed["signed_region"] = (
            parsed["header_bytes"] + b"\x00" + parsed["enc_key"] + parsed["body"])
        with self.assertRaises(secure_message.VerificationError):
            secure_message.open_message(parsed, self.recv_priv, self.send_pub, last_seq=0)

    def test_11_forged_sender_rejected(self):
        """Case 11 (impersonation): a message signed by someone other than the
        sender we hold the key for is rejected."""
        mallory_priv, _ = rsa_keyexchange.generate_rsa_keypair(2048)
        frame = secure_message.build_message(
            b"I am the sender, trust me", secure_message.KIND_TEXT, self.des_key,
            self.recv_pub, mallory_priv, 1)
        parsed = secure_message.parse_message(frame[4:])
        with self.assertRaises(secure_message.VerificationError):
            secure_message.open_message(parsed, self.recv_priv, self.send_pub, last_seq=0)

    def test_12_voice_sized_payload_roundtrip(self):
        """Case 12: a ~1-minute voice-sized payload (16 kHz x 16-bit x 60 s
        = 1.92 MB) survives the full pipeline byte-for-byte."""
        payload = os.urandom(16000 * 2 * 60)
        parsed = self._wrap(payload, seq=1, kind=secure_message.KIND_VOICE)
        out = secure_message.open_message(parsed, self.recv_priv, self.send_pub, last_seq=0)
        self.assertEqual(out, payload)
        self.assertEqual(parsed["header"]["kind"], secure_message.KIND_VOICE)


class TestKnownAnswerAndKeys(unittest.TestCase):
    def test_9_des_known_answer_vector(self):
        """Case 9: our DES matches the classic published test vector
        (key 133457799BBCDFF1, plaintext 0123456789ABCDEF ->
        ciphertext 85E813540F0AB405), so it is real DES, not a look-alike."""
        from Crypto.Cipher import DES
        key = bytes.fromhex("133457799BBCDFF1")
        pt = bytes.fromhex("0123456789ABCDEF")
        ct = DES.new(key, DES.MODE_ECB).encrypt(pt)
        self.assertEqual(ct.hex().upper(), "85E813540F0AB405")
        # Our wrapper adds one padding block; its first block is the same.
        self.assertEqual(des_cipher.encrypt_ecb(pt, key)[:8], ct)

    def test_13_wrong_des_key_cannot_decrypt(self):
        """Case 13 (confidentiality): decrypting with any other key does not
        give back the plaintext (bad padding or garbage)."""
        key, wrong = des_cipher.generate_des_key(), des_cipher.generate_des_key()
        msg = b"only the right key opens this"
        blob = des_cipher.encrypt_cbc(msg, key)
        try:
            out = des_cipher.decrypt_cbc(blob, wrong)
        except ValueError:
            out = None  # padding check failed - expected most of the time
        self.assertNotEqual(out, msg)

    def test_14_wrong_rsa_private_key_cannot_unwrap(self):
        """Case 14: only the intended receiver's private key unwraps the DES
        key (OAEP raises ValueError for any other key)."""
        _, pub = rsa_keyexchange.generate_rsa_keypair(2048)
        other_priv, _ = rsa_keyexchange.generate_rsa_keypair(2048)
        enc = rsa_keyexchange.encrypt_des_key(b"8bytekey", pub)
        with self.assertRaises(ValueError):
            rsa_keyexchange.decrypt_des_key(enc, other_priv)

    def test_16_weak_key_brute_force_recovers_message(self):
        """Case 16 (brute force): a message encrypted with the DEMO weak DES key
        can be recovered by trying every key in the small keyspace. (A real
        56-bit key would be infeasible; see assets/des_brute_force.png.)"""
        key = des_cipher.generate_weak_des_key(16)
        blob = des_cipher.encrypt_cbc(b"attack at dawn", key)
        res = des_cipher.brute_force_cbc(blob, 16)
        self.assertIsNotNone(res)
        found_key, plaintext, tries = res
        self.assertEqual(plaintext, b"attack at dawn")   # message recovered
        self.assertGreater(tries, 0)

    def test_17_secure_key_not_in_weak_space(self):
        """Case 17: a normal secure key is NOT in the weak keyspace, so the
        demo brute-forcer does not find it (confidentiality holds)."""
        blob = des_cipher.encrypt_cbc(b"secret", des_cipher.generate_des_key())
        self.assertIsNone(des_cipher.brute_force_cbc(blob, 14))

    def test_15_fingerprints_differ_for_different_keys(self):
        """Case 15: fingerprints are stable for one key and different for
        another - the basis of detecting key substitution."""
        _, pub_a = rsa_keyexchange.generate_rsa_keypair(2048)
        _, pub_b = rsa_keyexchange.generate_rsa_keypair(2048)
        self.assertEqual(rsa_keyexchange.key_fingerprint(pub_a),
                         rsa_keyexchange.key_fingerprint(pub_a))
        self.assertNotEqual(rsa_keyexchange.key_fingerprint(pub_a),
                            rsa_keyexchange.key_fingerprint(pub_b))


if __name__ == "__main__":
    unittest.main(verbosity=2)
