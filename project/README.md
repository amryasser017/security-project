# CS401 Secure Audio Messenger

A small desktop app that sends an encrypted message (text or a ~1-minute voice
clip) from a **Sender** laptop to a **Receiver** laptop over a TCP socket, and
lets a third **Attacker** laptop run a man-in-the-middle **lab proxy** to show,
in a controlled classroom setup, why the cryptography is needed.

Two algorithms, used the realistic ("hybrid") way:

| Algorithm | Role |
|-----------|------|
| **DES** (CBC) | Encrypts the actual message (text or voice). |
| **RSA** (OAEP + signature) | Transports the DES session key, and signs each message so tampering and forgery are detected. |

> The Attacker component is a **controlled simulation for the course's
> cryptanalysis requirement**. It is an explicit relay the Sender is pointed at,
> run on the three laptops your team owns, on your own network. It does no real
> interception (no ARP spoofing, nothing done to a device you don't control).
> Use it only in your own lab.

## Install

```bash
pip install -r requirements.txt
# Linux audio: sudo apt-get install libportaudio2
```

## Run

Same program on every laptop — pick the role at startup:

```bash
python -m gui.app
```

Or run a role headless from the terminal (useful for testing):

```bash
python -m network.receiver                 # on the receiver laptop
python -m network.sender 10.10.165.238          # sender -> receiver directly
python -m network.sender ATTACKER_IP 9999       # sender -> through the proxy
python -m network.mitm_proxy 10.10.165.238 passive   # on the attacker laptop
#   modes: passive | modify | drop | replay | keysub
```

## Tests

```bash
python -m unittest discover tests -v       # 15 unit + 10 integration
```

## Charts for the paper and slides

```bash
python -m tools.make_figures               # writes PNGs + results.json to assets/
```

## Layout

```
project/
  crypto/        des_cipher · rsa_keyexchange · secure_message
  network/       protocol · sender · receiver · mitm_proxy · scanner
  gui/           app.py  (role picker + 3 screens)
  audio_util.py  record / play / load / save WAV (+ availability check)
  tools/         make_figures.py (charts for the paper/slides)
  assets/        generated figures
  tests/         test_crypto (15 cases) · test_integration (10 cases)
```

See `docs/` for the full spec, the test plan, the demo script, and the paper
outline.
