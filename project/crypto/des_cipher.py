"""
DES encryption/decryption for CS401 project.

DES is the primary algorithm: it encrypts the actual message (text or voice).
It is a 64-bit block cipher with a 56-bit effective key (8-byte key where the
low bit of each byte is parity), exactly as described in Chapter 05.

We use CBC mode with a random IV so that identical plaintext blocks (e.g. the
silent parts of an audio file) do NOT produce identical ciphertext blocks.
This is what lets us show, in the cryptanalysis demo, why ECB leaks patterns
and CBC does not.

Dependency: pycryptodome  (pip install pycryptodome)
"""

from Crypto.Cipher import DES
from Crypto.Random import get_random_bytes

BLOCK_SIZE = 8  # DES block = 64 bits = 8 bytes


def generate_des_key() -> bytes:
    """Return a fresh random 8-byte (64-bit) DES key."""
    return get_random_bytes(8)


def _pad(data: bytes) -> bytes:
    """PKCS#7 padding so the data length is a multiple of 8 bytes."""
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len]) * pad_len


def _unpad(data: bytes) -> bytes:
    """Remove PKCS#7 padding. Raises ValueError on invalid padding,
    which is useful: a tampered ciphertext often fails here."""
    if not data or len(data) % BLOCK_SIZE != 0:
        raise ValueError("Invalid ciphertext length")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise ValueError("Invalid padding")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid padding")
    return data[:-pad_len]


def encrypt_cbc(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt with DES-CBC. Returns IV (8 bytes) + ciphertext."""
    iv = get_random_bytes(BLOCK_SIZE)
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return iv + cipher.encrypt(_pad(plaintext))


def decrypt_cbc(blob: bytes, key: bytes) -> bytes:
    """Decrypt a blob produced by encrypt_cbc (IV + ciphertext)."""
    iv, ciphertext = blob[:BLOCK_SIZE], blob[BLOCK_SIZE:]
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return _unpad(cipher.decrypt(ciphertext))


# ECB variants are provided ONLY for the cryptanalysis demo (pattern attack),
# to visually contrast with CBC. Do not use ECB for the real message.
def encrypt_ecb(plaintext: bytes, key: bytes) -> bytes:
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(_pad(plaintext))


def decrypt_ecb(ciphertext: bytes, key: bytes) -> bytes:
    cipher = DES.new(key, DES.MODE_ECB)
    return _unpad(cipher.decrypt(ciphertext))


# ---------------------------------------------------------------------------
# WEAK-KEY DEMO (for the live brute-force demonstration ONLY)
#
# A real DES key is 56 effective bits (2^55 average tries), which takes years
# on a laptop - see assets/des_brute_force.png. To SHOW a brute-force attack
# live in class, the Sender can switch on "weak-key demo mode", which draws the
# DES key from a tiny keyspace (default 2^16) by fixing all but the last couple
# of bytes. The attacker can then try every key in a few seconds and recover the
# message. This proves the *principle* that a small key space is breakable; the
# full 56-bit cost is the honest number quoted in the paper.
# ---------------------------------------------------------------------------
import random as _random

# Fixed high bytes shared by Sender and Attacker in the demo. Only the low
# `bits` bits of the key vary, so the search space is exactly 2**bits.
WEAK_PREFIX = b"\x8f\x3a\xc1\x55\x90\x00\x00\x00"
DEFAULT_WEAK_BITS = 16


def weak_key_from_int(n: int, bits: int = DEFAULT_WEAK_BITS) -> bytes:
    """Build the demo DES key whose varying part is the integer n."""
    nbytes = (bits + 7) // 8
    low = (n & ((1 << bits) - 1)).to_bytes(nbytes, "big")
    key = bytearray(WEAK_PREFIX[:8])
    key[8 - nbytes:] = low
    return bytes(key)


def generate_weak_des_key(bits: int = DEFAULT_WEAK_BITS) -> bytes:
    """A random key from the small demo keyspace (NOT secure - demo only)."""
    return weak_key_from_int(_random.randrange(1 << bits), bits)


def looks_like_message(plaintext: bytes) -> bool:
    """Heuristic the brute-forcer uses to recognise a correctly decrypted
    message: a WAV clip starts with 'RIFF', and text decodes as UTF-8 with
    only printable / whitespace characters."""
    if plaintext[:4] == b"RIFF":
        return True
    try:
        s = plaintext.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(ch.isprintable() or ch in "\r\n\t " for ch in s)


def _padding_ok_fast(blob: bytes, key: bytes) -> bool:
    """Cheap pre-filter: decrypt ONLY the final block and check PKCS#7 padding.
    This is O(1) per key no matter how big the message is, so brute force stays
    fast even on a ~2 MB voice clip. The real (true) key always passes this, so
    it never rejects the answer - it just skips most wrong keys without having
    to decrypt the whole payload."""
    if len(blob) < 16:   # need at least IV + one block
        return False
    c_prev = blob[-16:-8]      # the block before the last ciphertext block
    c_last = blob[-8:]
    dec = DES.new(key, DES.MODE_ECB).decrypt(c_last)
    last_pt = bytes(a ^ b for a, b in zip(dec, c_prev))  # CBC: XOR previous ct
    pad = last_pt[-1]
    return 1 <= pad <= BLOCK_SIZE and last_pt[-pad:] == bytes([pad]) * pad


def _first_block_plausible(blob: bytes, key: bytes) -> bool:
    """Cheap secondary filter: decrypt only the FIRST block and check it looks
    like the start of a real message (a WAV begins with 'RIFF', text is
    printable). Only used when the message is longer than one block, so it never
    rejects a short message whose single block holds padding."""
    iv = blob[:BLOCK_SIZE]
    first = DES.new(key, DES.MODE_CBC, iv).decrypt(blob[BLOCK_SIZE:2 * BLOCK_SIZE])
    if first[:4] == b"RIFF":
        return True
    return all(32 <= b < 127 or b in (9, 10, 13) for b in first)


def brute_force_cbc(blob: bytes, bits: int = DEFAULT_WEAK_BITS,
                    validator=None, progress=None, should_stop=None):
    """Try every key in the 2**bits demo keyspace against a DES-CBC blob.

    For speed, each key is first tested on just the last block (padding check)
    and, for multi-block messages, the first block (looks-like-a-message check);
    only keys that pass both are fully decrypted and run through `validator`
    (default: looks_like_message). This keeps brute force fast even on a ~2 MB
    voice clip. Returns (key, plaintext, tries) for the first match, or None.
    `progress(done, total)` and `should_stop()` let a GUI show a bar and cancel.
    """
    validator = validator or looks_like_message
    multiblock = (len(blob) - BLOCK_SIZE) > BLOCK_SIZE   # more than one block
    total = 1 << bits
    for n in range(total):
        if should_stop is not None and should_stop():
            return None
        if progress is not None and (n & 0x3FF) == 0:
            progress(n, total)
        key = weak_key_from_int(n, bits)
        if not _padding_ok_fast(blob, key):
            continue                      # fast reject on the last block
        if multiblock and not _first_block_plausible(blob, key):
            continue                      # fast reject on the first block
        try:
            pt = decrypt_cbc(blob, key)   # both filters passed -> decrypt all
        except ValueError:
            continue
        if validator(pt):
            if progress is not None:
                progress(total, total)
            return key, pt, n + 1
    return None
