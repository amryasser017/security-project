"""
Secure message packaging for CS401 project.

This module is the "glue" that combines the two algorithms into one message the
sender transmits and the receiver verifies:

  1. DES-CBC encrypts the payload (text bytes or voice bytes).
  2. RSA-OAEP encrypts the DES session key with the receiver's public key.
  3. SHA-256 + RSA signature over the ciphertext proves it was not modified
     in transit and that it came from the real sender.

A message is serialised to a simple length-prefixed binary frame so it can be
sent over a TCP socket. A sequence number + timestamp are included and signed,
which lets the receiver reject replayed messages in the active-attack demo.

Message types let us send text now and voice (or anything else) later without
changing the protocol: only the one-byte 'kind' field changes.
"""

import json
import struct
import time

from . import des_cipher
from . import rsa_keyexchange

KIND_TEXT = "text"
KIND_VOICE = "voice"


def build_message(payload: bytes, kind: str, des_key: bytes,
                  receiver_public_key, sender_private_key, seq: int) -> bytes:
    """Sender side: produce the bytes to put on the wire."""
    body = des_cipher.encrypt_cbc(payload, des_key)          # layer 1: DES
    enc_key = rsa_keyexchange.encrypt_des_key(des_key, receiver_public_key)  # layer 2: RSA

    header = {
        "kind": kind,
        "seq": seq,
        "ts": time.time(),
        "body_len": len(body),
        "enc_key_len": len(enc_key),
    }
    header_bytes = json.dumps(header).encode("utf-8")

    # Sign exactly what the receiver will verify: header + enc_key + body.
    signed_region = header_bytes + b"\x00" + enc_key + body
    signature = rsa_keyexchange.sign(signed_region, sender_private_key)  # layer 3: signature

    # Frame: [4-byte total len][4-byte header len][header][enc_key][body][sig]
    frame = (
        struct.pack(">I", len(header_bytes))
        + header_bytes
        + struct.pack(">I", len(enc_key)) + enc_key
        + struct.pack(">I", len(body)) + body
        + struct.pack(">I", len(signature)) + signature
    )
    return struct.pack(">I", len(frame)) + frame


def _read_field(buf, offset):
    (length,) = struct.unpack(">I", buf[offset:offset + 4])
    start = offset + 4
    return buf[start:start + length], start + length


def parse_message(frame_without_outer_len: bytes):
    """Split a frame into its parts. Returns a dict. Does no crypto."""
    buf = frame_without_outer_len
    header_bytes, off = _read_field(buf, 0)
    enc_key, off = _read_field(buf, off)
    body, off = _read_field(buf, off)
    signature, off = _read_field(buf, off)
    header = json.loads(header_bytes.decode("utf-8"))
    signed_region = header_bytes + b"\x00" + enc_key + body
    return {
        "header": header,
        "header_bytes": header_bytes,
        "enc_key": enc_key,
        "body": body,
        "signature": signature,
        "signed_region": signed_region,
    }


class VerificationError(Exception):
    pass


def open_message(parsed: dict, receiver_private_key, sender_public_key,
                 last_seq: int = -1) -> bytes:
    """Receiver side: verify signature, reject replays, then decrypt.

    Raises VerificationError if the signature is invalid (tampering) or the
    sequence number is not newer than the last one seen (replay).
    """
    if not rsa_keyexchange.verify(parsed["signed_region"], parsed["signature"],
                                  sender_public_key):
        raise VerificationError("Signature invalid - message was modified or forged")

    seq = parsed["header"].get("seq", -1)
    if seq <= last_seq:
        raise VerificationError(f"Replay detected - seq {seq} already seen")

    des_key = rsa_keyexchange.decrypt_des_key(parsed["enc_key"], receiver_private_key)
    payload = des_cipher.decrypt_cbc(parsed["body"], des_key)
    return payload
