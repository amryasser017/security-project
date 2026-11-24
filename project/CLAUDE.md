# CLAUDE.md — project rules for Claude Code

This file is read automatically by Claude Code. Follow it on every turn.

## What this project is
CS401 (Computer Security) course project. A Python desktop app run on three
laptops — Sender, Receiver, Attacker — that sends an encrypted message (text or
~1-minute voice) over TCP and demonstrates man-in-the-middle cryptanalysis in a
controlled lab setup.

## Design decisions — do not change without asking
- **DES (CBC)** encrypts the message payload. It is the primary cipher.
- **RSA (OAEP)** encrypts/transports the 8-byte DES session key only.
- **RSA signatures (SHA-256)** sign each message for integrity + authenticity.
- RSA never encrypts the audio/text directly (size + speed).
- One direction: Sender → Receiver. Keep it simple.
- Message framing: 4-byte length prefix + binary fields (see
  `crypto/secure_message.py`). Keep it stable so the proxy keeps working.

## Scope & conduct (important)
- The Attacker is a **controlled classroom simulation**: an explicit relay the
  Sender is configured to connect to, on the team's own three laptops and own
  network. Its purpose is to show the crypto protections working.
- Do **not** add ARP spoofing, sniffing of third parties, credential capture,
  voice-cloning/impersonation tooling, or anything that acts on a device or
  person the team does not control. Keep features normal and demo-focused.
- The network scanner is ping-only, on the local /24.

## Working rules
- Run `python -m unittest discover tests -v` after every change. Keep all tests
  green (currently 15 unit + 10 integration = 25).
- Long-running work (audio, scanning, sockets) runs in background threads; never
  block the GUI thread.
- Make small, explained changes. Summarize what changed and why each turn.
- Ask before adding any new dependency or any feature beyond `../CLAUDE_CODE_PROMPT.md`.
- Keep code commented the way the scaffold is — a 4th-year student should be able
  to explain every line in the discussion.

## Commands
```bash
pip install -r requirements.txt
python -m gui.app                      # GUI with role picker
python -m network.receiver             # headless receiver
python -m network.sender <ip> [port]   # headless sender (port 9999 = via proxy)
python -m network.mitm_proxy <ip> <mode>   # passive|modify|drop|replay|keysub
python -m tools.make_figures           # regenerate charts into assets/
python -m unittest discover tests -v   # tests
```

## References
Course chapter PDFs are in `../references/`. Cite Chapter 05 (DES) and
Chapter 07 (Symmetric & Asymmetric Key) in the paper.
