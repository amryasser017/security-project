"""
RSA for CS401 project.

RSA's job here is deliberately small and realistic: it transports the 8-byte
DES key from the sender to the receiver at the start of a session, and it signs
each message so the receiver can detect tampering. RSA does NOT encrypt the
audio/text itself — that is DES's job. This is the standard "hybrid" use of RSA
and matches the course's Setting-of-Implementation note (symmetric for data,
asymmetric for key exchange).

Why not encrypt the voice with RSA directly: a 2048-bit RSA key can only
encrypt ~190 bytes at a time, while a one-minute voice clip is ~1-2 MB. DES has
no such limit and is far faster.

Dependency: pycryptodome
"""

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256


def generate_rsa_keypair(bits: int = 2048):
    """Return (private_key, public_key) as RSA key objects."""
    key = RSA.generate(bits)
    return key, key.publickey()


def export_public_key(public_key) -> bytes:
    return public_key.export_key(format="PEM")


def import_public_key(pem: bytes):
    return RSA.import_key(pem)


def export_private_key(private_key) -> bytes:
    return private_key.export_key(format="PEM")


def import_private_key(pem: bytes):
    return RSA.import_key(pem)


# ---- Key transport: encrypt/decrypt the DES session key ----
def encrypt_des_key(des_key: bytes, receiver_public_key) -> bytes:
    """Encrypt the DES key with the receiver's public key (RSA-OAEP)."""
    cipher = PKCS1_OAEP.new(receiver_public_key)
    return cipher.encrypt(des_key)


def decrypt_des_key(encrypted_key: bytes, receiver_private_key) -> bytes:
    """Receiver recovers the DES key with its private key."""
    cipher = PKCS1_OAEP.new(receiver_private_key)
    return cipher.decrypt(encrypted_key)


# ---- Signature: integrity + authenticity of each message ----
def sign(data: bytes, sender_private_key) -> bytes:
    """Sign data with the sender's private key. Returns the signature."""
    h = SHA256.new(data)
    return pkcs1_15.new(sender_private_key).sign(h)


def verify(data: bytes, signature: bytes, sender_public_key) -> bool:
    """True if the signature is valid for data under the sender's public key."""
    h = SHA256.new(data)
    try:
        pkcs1_15.new(sender_public_key).verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False


def key_fingerprint(public_key) -> str:
    """Short SHA-256 fingerprint of a public key, shown in the GUI so the two
    sides can verify out-of-band that no key substitution happened."""
    h = SHA256.new(export_public_key(public_key))
    hexd = h.hexdigest()
    return ":".join(hexd[i:i + 4] for i in range(0, 16, 4)).upper()
