# CS401 Secure Audio Messenger — Specification

## 1. Goal
Send a confidential, integrity-protected message (text or a ~1-minute voice
clip) from a Sender laptop to a Receiver laptop over a TCP network, and
demonstrate — in a controlled lab — passive and active man-in-the-middle
attacks, showing the cryptography defeat them.

## 2. Actors (three laptops, same program, role chosen at startup)
- **Sender (client):** records/types a message, encrypts, sends.
- **Receiver (server):** listens, verifies, decrypts, displays/plays.
- **Attacker (MITM lab proxy):** an explicit relay the Sender is pointed at, on
  the team's own network, used only to demonstrate the required cryptanalysis.

## 3. Cryptographic design (hybrid)
| Layer | Mechanism | Purpose |
|-------|-----------|---------|
| 1 | DES-CBC, random IV, PKCS#7 | Confidentiality of the payload |
| 2 | RSA-OAEP (2048-bit) | Transport the per-message 8-byte DES key |
| 3 | SHA-256 + RSA (PKCS#1 v1.5) signature | Integrity + authenticity |

- DES is the primary/required cipher (Chapter 05). 64-bit block, 56-bit key.
- CBC (not ECB) so repeated plaintext blocks — e.g. silence in audio — don't
  show as repeated ciphertext. ECB functions exist only for the pattern-attack
  contrast in the demo.
- RSA used the realistic way (Chapter 07): key exchange + signatures, not bulk
  encryption. A 2048-bit RSA block holds ~190 bytes; a 1-minute 16 kHz/16-bit
  mono clip is ~1.9 MB — far too large for direct RSA.

## 4. Message format (on the wire)
```
[4-byte total length]
  [4-byte header length][header JSON]      # kind, seq, ts, lengths
  [4-byte len][RSA-encrypted DES key]
  [4-byte len][IV + DES-CBC ciphertext]
  [4-byte len][RSA signature over header+enckey+body]
```
- `seq` (sequence number) + `ts` (timestamp) are inside the signed region, so a
  replayed or reordered message is detectable.
- Replay check: `seq` must strictly increase **per connection** (so an honest
  sender who reconnects is not wrongly rejected), and the receiver also keeps a
  SHA-256 digest of every accepted signature, so a captured frame replayed on a
  **new** connection is rejected too.
- `kind` is `text` or `voice`; adding other payload types later needs no
  protocol change.

## 5. Session handshake
1. Receiver accepts a TCP connection and sends its RSA **public key**.
2. Sender imports it, then sends its own **public key** (so the receiver can
   verify the sender's signatures).
3. Both screens display **two** key fingerprints (the receiver key and the
   sender key, as each side sees them). The users compare them out-of-band to
   detect key substitution.
4. Messages flow Sender → Receiver.

## 6. Attacks demonstrated
| Attack | Type | Proxy action | Expected result |
|--------|------|--------------|-----------------|
| Eavesdrop | Passive | Forward + log | Delivered, but log shows only ciphertext |
| Pattern | Passive | Compare ECB vs CBC | ECB leaks repeated blocks; CBC does not |
| Modify | Active | Flip a ciphertext byte, forward | Receiver: "Signature invalid" |
| Replay | Active | Forward twice | Receiver: "Replay detected" |
| Drop | Active | Don't forward | Receiver gets nothing |
| Key substitution (`keysub`) | Active | Swap both public keys at the handshake, decrypt, re-encrypt, re-sign | Attacker reads the plaintext and the receiver accepts, **but** the fingerprints no longer match |

Each attack is shown with protection **off** (attack succeeds) and **on**
(attack detected), which is the "with clarification" evidence the rubric wants.

## 7. Audio
- 16 kHz, 16-bit, mono WAV, in memory. Record ~60 s, send as one message.
- If audio libraries/mic are unavailable, the app runs text-only without
  crashing.

## 8. Non-goals
- No two-way/full-duplex (one direction only, per the instructor).
- No real interception of third-party traffic; no ARP spoofing; no impersonation
  tooling. The attacker is a consented lab relay only.

## 9. Platforms
Python 3.10+. Windows/Linux/macOS. Firewall must allow TCP 12347 (and 9999 for
the proxy) on the LAN.
