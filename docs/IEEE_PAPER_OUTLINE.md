# IEEE Paper Outline — CS401 Secure Audio Messenger

> **The full draft is in [`paper/paper.tex`](paper/paper.tex)** (IEEEtran, ready for
> Overleaf: upload `paper.tex` + `paper/figures/`). Search it for `TODO`
> (names, emails, demo-day numbers). This outline is kept for reference.

Paste into the IEEE conference template (Word/Overleaf link is in
`references/`). Target 5–8 pages. Fill the bracketed parts with your results.

**Title:** A Hybrid DES–RSA Scheme for Secure Audio Messaging with a
Man-in-the-Middle Cryptanalysis Study

**Authors / org / emails:** [your names], Faculty of Computer Science,
October University for Modern Sciences and Arts (MSA), CS401.

## Abstract (~150 words)
State the problem (confidential audio over an untrusted LAN), the approach
(DES-CBC for the message, RSA-OAEP for key transport, RSA/SHA-256 signatures for
integrity), the demo (3-laptop MITM: passive + active), and the headline result
([e.g. "all active attacks detected; confidentiality preserved under passive
interception"]).

## I. Introduction
- Motivation: voice messaging over shared networks; eavesdropping and tampering.
- Contribution: a working 3-node system + a reproducible cryptanalysis demo.
- Scope note: controlled lab, own network.

## II. Background (cite course chapters)
- Symmetric vs asymmetric crypto (Ch. 07).
- DES: 64-bit block, 56-bit key, 16 rounds, structure and known weaknesses
  (Ch. 05). Mention AES/3DES as stronger successors.
- Modes of operation: ECB vs CBC and why CBC (Ch. 04/06).
- Hashing + signatures (Ch. 08).

## III. Threat Model
- Attacker sits on the path (MITM). Can observe, modify, drop, replay, and
  attempt key substitution.
- Assumptions: endpoints trusted; attacker on-path only; own-network lab.

## IV. System Architecture
- Figure: Sender → (Attacker proxy) → Receiver, TCP/12347.
- The three roles; one program, role chosen at startup.
- Message format diagram (from SPEC.md §4).
- Handshake + key fingerprints.

## V. Cryptographic Protocol
- Layer 1: DES-CBC(payload, random IV).
- Layer 2: RSA-OAEP(DES key, receiver public key).
- Layer 3: Sign(SHA-256(header‖enckey‖body), sender private key).
- Why hybrid: RSA size/speed limits vs DES throughput (include the ~190-byte
  RSA block vs ~1.9 MB clip argument).

## VI. Implementation
- Python, pycryptodome, CustomTkinter, sockets, sounddevice.
- Module map (crypto/, network/, gui/).
- Audio: 16 kHz/16-bit mono, 60 s, single message.

## VII. Cryptanalysis Experiments
For each: method, protection off result, protection on result, screenshot.
- A. Passive eavesdropping (ciphertext only).
- B. Pattern attack: ECB vs CBC block-repetition figure.
- C. Modification → signature failure.
- D. Replay → sequence-number rejection.
- E. Drop → availability impact.
- F. Key substitution → fingerprint mismatch.

## VIII. Results and Discussion
- Table I: attacks × {off, on} outcomes.
- Fig: encryption-time comparison (DES vs RSA on equal data) — from `assets/`.
- Fig: message-size breakdown (payload vs enc-key vs signature).
- Fig: waveform/spectrogram original vs ciphertext-as-audio.
- Discuss DES's 56-bit weakness and brute-force feasibility at a high level;
  recommend AES for production.

## IX. Conclusion
- Hybrid DES–RSA delivered confidentiality + integrity; all active attacks
  detected in the lab.

## X. Future Work
- AES/3DES instead of DES; authenticated encryption (GCM); Diffie–Hellman;
  certificate-based key authentication to remove manual fingerprint checks;
  real-time streaming.

## Acknowledgement
- Instructor, MSA, CS401.

## References
- Course chapters 01–08 (MSA, 2025/2026).
- Stallings, *Cryptography and Network Security*.
- NIST FIPS 46-3 (DES), PKCS#1 (RSA), FIPS 180-4 (SHA-256).
- pycryptodome documentation.
