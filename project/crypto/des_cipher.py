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
