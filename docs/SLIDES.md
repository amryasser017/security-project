# CS401 — Slide Deck (10 slides) with Speaker Notes

Covers every item in the rubric's PowerPoint row: title, authors,
organization, emails, problem identification, contents, introduction,
mathematical and architecture model, tests, results, conclusion, future work,
references, acknowledgement, plus charts and an animation/GIF. All figures are
in `project/assets/` (regenerate with `python -m tools.make_figures`).
Each slide is meant to take about 1 minute.

**Animation/GIF:** record the key-substitution moment on demo day (DEMO_SCRIPT
§6) as a short GIF and put it on slide 7. On slide 4, add a "fly-in"
animation for each of the three layers.

---

## Slide 1 — Title
- **A Hybrid DES–RSA Scheme for Secure Voice Messaging with a MITM Cryptanalysis Study**
- [Author 1] · [Author 2] (TODO)
- Faculty of Computer Science, October University for Modern Sciences and Arts (MSA)
- [emails] (TODO) · CS401 Computer Security · Fall 2026

> **Notes:** "We built a messenger that sends a one-minute voice note between
> laptops so that someone sitting in the middle of the network can't read it,
> change it or replay it — and we attacked it ourselves to prove that."

## Slide 2 — Contents
1. Problem · 2. Cryptographic model · 3. Architecture · 4. Attacks ·
5. Tests · 6. Results · 7. Conclusion & future work

> **Notes:** Keep this short — 10 seconds.

## Slide 3 — Problem identification
- Voice notes cross networks we don't control (campus Wi-Fi, hotspots).
- An on-path attacker (MITM) can: **read · modify · replay · drop · swap keys**.
- Encryption alone stops reading only, so we also need integrity, authenticity
  and freshness.
- Goal: confidentiality + integrity + authenticity + replay protection, on 3 real laptops.
- *Visual:* Sender → 😈 → Receiver icon strip.

> **Notes:** Name the five attacker powers; each one comes back on slide 7.

## Slide 4 — Cryptographic model: three layers in sequence
| Layer | Algorithm | Gives us |
|-------|-----------|----------|
| 1 | **DES-CBC** (56-bit key, 64-bit block, random IV) | Confidentiality |
| 2 | **RSA-OAEP 2048** wraps the fresh DES key | Secure key exchange |
| 3 | **SHA-256 + RSA signature** over hdr‖EK‖IV‖C, seq inside | Integrity, authenticity, anti-replay |

- Math: Feistel round `Lᵢ = Rᵢ₋₁, Rᵢ = Lᵢ₋₁ ⊕ F(Rᵢ₋₁, Kᵢ)`; CBC
  `Cᵢ = E_K(Pᵢ ⊕ Cᵢ₋₁)`; RSA `c = mᵉ mod n`, `m = cᵈ mod n`; signature
  `s = H(m)ᵈ mod n`.
- Receiver order: **verify → check seq → unwrap key → decrypt**.

> **Notes:** Emphasise the three algorithms are layered (rubric: "combination
> of algorithms in sequential layers"). Explain "verify before decrypt": a
> tampered message is never even decrypted.

## Slide 5 — Architecture
- *Figure:* `architecture.png`.
- One program, three roles; TCP 12347 (Receiver) and 9999 (proxy).
- Handshake swaps public keys → **both screens show fingerprints**.
- Why hybrid: *Figure:* `timing_des_vs_rsa.png`. For the 60 s clip, DES takes
  65 ms vs RSA 1 s to encrypt and 8.4 s to decrypt.

> **Notes:** "RSA can only encrypt 190 bytes per block; our clip is 1.9 MB —
> that would be 10,106 RSA operations. So RSA only moves the 8-byte key."

## Slide 6 — Passive attack
- Proxy sees every packet → only ciphertext: `83 63 36 5b 08 5a ...`
- *Figure:* `waveform_vs_ciphertext.png` (the voice becomes white noise).
- Pattern attack: *Figure:* `ecb_vs_cbc.png`. With ECB, 92.7% of blocks
  repeat and the image leaks; with CBC, 0% repeat.

> **Notes:** Play 2 seconds of the ciphertext-as-audio if you can — it's
> memorable. Explain why CBC matters for audio: silence = repeated blocks.

## Slide 7 — Active attacks
| Attack | Result on Receiver |
|--------|--------------------|
| Modify 1 byte | 🔴 REJECTED — Signature invalid |
| Replay (same / new connection) | 🔴 REJECTED — Replay detected |
| Forged sender | 🔴 REJECTED — Signature invalid |
| Drop | nothing arrives (availability, not crypto) |
| **Key substitution** | 🟢 accepted & read by attacker… **but the fingerprints don't match** |
- *GIF:* the key-substitution moment from the demo.

> **Notes:** Spend the most time on key substitution: "This is the one attack
> the math can't stop by itself — it shows that RSA is only as good as your
> trust in the public key. Real systems use certificates; we use a
> fingerprint comparison."

## Slide 8 — Testing
- **Unit tests: 15 cases**, including the DES known-answer vector, wrong-key
  failures, tamper, forgery and replay.
- **Integration tests: 10 cases** over real TCP sockets, covering every proxy
  mode, reconnect, cross-connection replay, key substitution and a 60 s WAV.
- **User acceptance:** 3 laptops on our own hotspot (Sender · Attacker ·
  Receiver) — table from DEMO_SCRIPT §7.
- Bug found by testing: replay state was shared across connections, so an
  honest reconnect was rejected. We fixed it and added a regression test.

> **Notes:** The rubric asks for an error discussion — the reconnect bug is a
> real one we found and fixed. Mention it.

## Slide 9 — Results
- *Figure:* `message_size_breakdown.png`. Fixed overhead of 638 B: 0.03% of a
  voice message.
- *Figure:* `des_brute_force.png`. DES falls in ~10 hours on dedicated hardware
  (EFF Deep Crack: 56 hours in 1998); AES-128 is out of reach.
- 60 s voice: 69 ms to build, 64 ms to verify and decrypt.
- 25/25 automated tests pass; all acceptance cases pass. (TODO: confirm after the demo.)

> **Notes:** Be honest about DES: it's the course's cipher and fine for the
> demo, but its 56-bit key is the weak point; per-message keys limit the damage.

## Slide 10 — Conclusion, future work, references, acknowledgement
- **Conclusion:** the three layers gave confidentiality + integrity + authenticity;
  every active attack except drop was detected (key substitution by fingerprint).
- **Future work:** AES-GCM · certificates/PKI · Diffie–Hellman forward secrecy ·
  timestamp freshness + ACKs · real-time two-way streaming.
- **References:** CS401 Ch. 01–08; Stallings 8e; FIPS 46-3; NIST SP 800-38A;
  RFC 8017; FIPS 180-4; Rivest–Shamir–Adleman 1978; EFF *Cracking DES* 1998.
- **Acknowledgement:** CS401 instructor & TAs, MSA University. (TODO names)

> **Notes:** End with "Questions?" and leave the architecture figure up during Q&A.
