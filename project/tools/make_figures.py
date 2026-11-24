"""
Generate every chart/figure used in the IEEE paper and the slides.

Run from the project/ folder:
    python -m tools.make_figures

Writes PNGs into assets/ and a numbers file assets/results.json that the
paper's tables quote. Needs matplotlib + numpy (dev-only dependencies; the app
itself does not need them).

Figures:
  1. architecture.png            - 3-laptop setup + the three crypto layers
  2. waveform_vs_ciphertext.png  - plaintext audio vs ciphertext played as audio
  3. ecb_vs_cbc.png              - pattern attack: image encrypted with ECB vs CBC
  4. timing_des_vs_rsa.png       - encryption time vs payload size
  5. message_size_breakdown.png  - what a frame is made of (text and 60 s voice)
  6. des_brute_force.png         - time to brute-force DES vs AES at various rates
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

from crypto import des_cipher, rsa_keyexchange, secure_message

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets")
SR = 16000
plt.rcParams.update({"font.size": 10, "axes.spines.top": False,
                     "axes.spines.right": False, "savefig.dpi": 200})
BLUE, ORANGE, GREEN, RED, GREY = "#2a6fb0", "#e08a1e", "#2e9d5b", "#c0392b", "#7f8c8d"


def save(fig, name):
    path = os.path.join(OUT, name)
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print("wrote", path)


# --------------------------------------------------------------------------
def speech_like_signal(seconds=4.0):
    """Synthetic 'voice': harmonic syllables with pauses (no real recording
    needed, so the figure is reproducible)."""
    rng = np.random.default_rng(401)
    t = np.arange(int(seconds * SR)) / SR
    sig = np.zeros_like(t)
    start = 0.15
    while start < seconds - 0.3:
        dur = rng.uniform(0.15, 0.35)
        f0 = rng.uniform(110, 220)
        m = (t >= start) & (t < start + dur)
        tt = t[m] - start
        env = np.sin(np.pi * tt / dur) ** 2
        syl = sum((0.6 / k) * np.sin(2 * np.pi * f0 * k * tt) for k in range(1, 7))
        sig[m] += env * syl
        start += dur + rng.uniform(0.05, 0.4)
    sig += 0.01 * rng.standard_normal(len(t))
    return (sig / np.max(np.abs(sig)) * 20000).astype(np.int16)


def fig_waveform():
    pcm = speech_like_signal()
    key = des_cipher.generate_des_key()
    ct = des_cipher.encrypt_cbc(pcm.tobytes(), key)[8:8 + pcm.nbytes]
    ct_pcm = np.frombuffer(ct, dtype=np.int16)
    t = np.arange(len(pcm)) / SR

    fig, ax = plt.subplots(2, 2, figsize=(10, 5.2))
    ax[0, 0].plot(t, pcm, color=BLUE, lw=0.4)
    ax[0, 0].set_title("Plaintext voice (what the Sender recorded)")
    ax[0, 1].plot(t, ct_pcm, color=RED, lw=0.2)
    ax[0, 1].set_title("DES-CBC ciphertext played as audio (what the MITM gets)")
    for a in ax[0]:
        a.set_xlabel("time (s)"); a.set_ylabel("amplitude"); a.set_ylim(-33000, 33000)
    for a, x, title in [(ax[1, 0], pcm, "Spectrogram - plaintext"),
                        (ax[1, 1], ct_pcm, "Spectrogram - ciphertext")]:
        a.specgram(x.astype(float), NFFT=512, Fs=SR, noverlap=256, cmap="magma")
        a.set_title(title); a.set_xlabel("time (s)"); a.set_ylabel("Hz")
    fig.suptitle("Passive attack: the eavesdropper only gets white noise", fontweight="bold")
    fig.tight_layout()
    save(fig, "waveform_vs_ciphertext.png")


# --------------------------------------------------------------------------
def test_image(w=256, h=192):
    """Draw a simple logo-like image with big flat regions (the worst case for
    ECB, like the famous 'ECB penguin')."""
    fig = plt.figure(figsize=(w / 100, h / 100), dpi=100)
    ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, w); ax.set_ylim(0, h); ax.axis("off")
    fig.patch.set_facecolor("white")
    ax.add_patch(plt.Circle((60, 110), 42, color="black"))
    ax.add_patch(plt.Rectangle((130, 60), 100, 90, color="#555555"))
    ax.text(w / 2, 22, "CS401", ha="center", va="center", fontsize=30,
            fontweight="bold", color="black")
    fig.canvas.draw()
    img = np.asarray(fig.canvas.buffer_rgba())[:, :, 0].copy()
    plt.close(fig)
    return img[:h, :w]


def fig_ecb_vs_cbc():
    img = test_image()
    key = des_cipher.generate_des_key()
    raw = img.tobytes()
    ecb = des_cipher.encrypt_ecb(raw, key)[:len(raw)]
    cbc = des_cipher.encrypt_cbc(raw, key)[8:8 + len(raw)]
    as_img = lambda b: np.frombuffer(b, dtype=np.uint8).reshape(img.shape)

    def repeated_blocks(b):
        blocks = [b[i:i + 8] for i in range(0, len(b), 8)]
        return 1 - len(set(blocks)) / len(blocks)

    stats = {"ecb_repeated_block_ratio": repeated_blocks(ecb),
             "cbc_repeated_block_ratio": repeated_blocks(cbc),
             "plain_repeated_block_ratio": repeated_blocks(raw)}

    fig, ax = plt.subplots(1, 3, figsize=(10, 3.2))
    for a, im, title in [(ax[0], img, "Plaintext image"),
                         (ax[1], as_img(ecb), f"DES-ECB  ({stats['ecb_repeated_block_ratio']:.0%} repeated blocks)"),
                         (ax[2], as_img(cbc), f"DES-CBC  ({stats['cbc_repeated_block_ratio']:.0%} repeated blocks)")]:
        a.imshow(im, cmap="gray", vmin=0, vmax=255, interpolation="nearest")
        a.set_title(title); a.axis("off")
    fig.suptitle("Pattern attack: ECB leaks the shape, CBC (our choice) hides it",
                 fontweight="bold")
    fig.tight_layout()
    save(fig, "ecb_vs_cbc.png")
    return stats


# --------------------------------------------------------------------------
def rsa_encrypt_bulk(data, pub):
    """What it would cost to encrypt the WHOLE payload with RSA-OAEP
    (190-byte chunks for a 2048-bit key). We do NOT do this in the app."""
    from Crypto.Cipher import PKCS1_OAEP
    c = PKCS1_OAEP.new(pub)
    return [c.encrypt(data[i:i + 190]) for i in range(0, len(data), 190)]


def rsa_decrypt_bulk(chunks, priv):
    from Crypto.Cipher import PKCS1_OAEP
    c = PKCS1_OAEP.new(priv)
    return b"".join(c.decrypt(x) for x in chunks)


def best_of(fn, n=3):
    best = float("inf")
    for _ in range(n):
        t0 = time.perf_counter(); fn(); best = min(best, time.perf_counter() - t0)
    return best


def fig_timing():
    priv, pub = rsa_keyexchange.generate_rsa_keypair(2048)
    key = des_cipher.generate_des_key()
    sizes = [1_000, 10_000, 100_000, 1_920_000]  # last = 60 s of 16 kHz/16-bit audio
    rows = []
    for n in sizes:
        data = os.urandom(n)
        des_enc = best_of(lambda: des_cipher.encrypt_cbc(data, key))
        blob = des_cipher.encrypt_cbc(data, key)
        des_dec = best_of(lambda: des_cipher.decrypt_cbc(blob, key))
        reps = 3 if n <= 100_000 else 1
        rsa_enc = best_of(lambda: rsa_encrypt_bulk(data, pub), reps)
        chunks = rsa_encrypt_bulk(data, pub)
        rsa_dec = best_of(lambda: rsa_decrypt_bulk(chunks, priv), reps)
        rows.append({"bytes": n, "des_enc_s": des_enc, "des_dec_s": des_dec,
                     "rsa_enc_s": rsa_enc, "rsa_dec_s": rsa_dec,
                     "rsa_ciphertext_bytes": 256 * len(chunks)})
        print(f"  {n:>9,} B  DES {des_enc*1e3:8.2f}/{des_dec*1e3:8.2f} ms   "
              f"RSA {rsa_enc*1e3:9.1f}/{rsa_dec*1e3:9.1f} ms")

    # The actual hybrid cost for a 60 s clip (what the app really does).
    wav = os.urandom(1_920_000)
    send_priv, send_pub = rsa_keyexchange.generate_rsa_keypair(2048)
    build = best_of(lambda: secure_message.build_message(
        wav, "voice", key, pub, send_priv, 1))
    frame = secure_message.build_message(wav, "voice", key, pub, send_priv, 1)
    parsed = secure_message.parse_message(frame[4:])
    open_ = best_of(lambda: secure_message.open_message(parsed, priv, send_pub, 0))

    x = np.arange(len(sizes))
    labels = ["1 KB\n(text)", "10 KB", "100 KB", "1.92 MB\n(60 s voice)"]
    fig, ax = plt.subplots(figsize=(8, 4))
    w = 0.2
    for i, (k, lab, col) in enumerate([("des_enc_s", "DES-CBC encrypt", BLUE),
                                       ("des_dec_s", "DES-CBC decrypt", "#7fb3e0"),
                                       ("rsa_enc_s", "RSA-OAEP encrypt (bulk)", ORANGE),
                                       ("rsa_dec_s", "RSA-OAEP decrypt (bulk)", RED)]):
        ax.bar(x + (i - 1.5) * w, [r[k] * 1000 for r in rows], w, label=lab, color=col)
    ax.set_yscale("log"); ax.set_ylabel("time (ms, log scale)")
    ax.set_xticks(x); ax.set_xticklabels(labels)
    ax.set_title("Why hybrid: encrypting the payload with RSA is orders of magnitude slower",
                 fontweight="bold")
    ax.legend(frameon=False, ncol=2, fontsize=9)
    fig.tight_layout()
    save(fig, "timing_des_vs_rsa.png")
    return {"rows": rows, "hybrid_60s_build_s": build, "hybrid_60s_open_s": open_}


# --------------------------------------------------------------------------
def frame_parts(payload_len, kind):
    priv, pub = rsa_keyexchange.generate_rsa_keypair(2048)
    key = des_cipher.generate_des_key()
    frame = secure_message.build_message(os.urandom(payload_len), kind, key, pub, priv, 1)
    p = secure_message.parse_message(frame[4:])
    return {
        "payload": payload_len,
        "IV + padding": len(p["body"]) - payload_len,
        "RSA-wrapped DES key": len(p["enc_key"]),
        "RSA signature": len(p["signature"]),
        "header + length fields": len(p["header_bytes"]) + 4 * 5,
        "total": len(frame),
    }


def fig_sizes():
    text = frame_parts(len("Meet me at the library at 5 pm."), "text")
    voice = frame_parts(1_920_044, "voice")  # 60 s WAV incl. 44-byte header
    parts = ["payload", "IV + padding", "RSA-wrapped DES key", "RSA signature",
             "header + length fields"]
    cols = [BLUE, GREY, ORANGE, RED, GREEN]
    fig, ax = plt.subplots(1, 2, figsize=(10, 3.4))
    for a, d, title in [(ax[0], text, f"Text message (31 chars) - {text['total']} bytes"),
                        (ax[1], voice, f"60 s voice message - {voice['total']:,} bytes")]:
        left = 0
        for p, c in zip(parts, cols):
            share = d[p] / d["total"] * 100
            a.barh([0], [share], left=left, color=c, label=f"{p} ({d[p]:,} B)")
            left += share
        a.set_xlim(0, 100); a.set_yticks([]); a.set_xlabel("% of frame")
        a.set_title(title)
        a.legend(frameon=False, fontsize=8, loc="upper center",
                 bbox_to_anchor=(0.5, -0.42), ncol=2)
    fig.suptitle("Message-size breakdown: crypto overhead is fixed (~0.5 KB)",
                 fontweight="bold")
    fig.tight_layout()
    save(fig, "message_size_breakdown.png")
    return {"text": text, "voice": voice}


# --------------------------------------------------------------------------
def fig_brute_force():
    """Expected (average) time to brute-force a key = keyspace/2 / rate."""
    rates = {"1 laptop\n(10^7 keys/s)": 1e7,
             "GPU rig\n(10^10 keys/s)": 1e10,
             "Dedicated hardware\n(10^12 keys/s)": 1e12}
    bits = {"DES (56-bit)": 56, "3DES (112-bit)": 112, "AES-128": 128}
    year = 3600 * 24 * 365
    fig, ax = plt.subplots(figsize=(8, 3.8))
    x = np.arange(len(rates)); w = 0.26
    data = {}
    for i, ((name, b), col) in enumerate(zip(bits.items(), [RED, ORANGE, GREEN])):
        secs = [2 ** (b - 1) / r for r in rates.values()]
        data[name] = secs
        ax.bar(x + (i - 1) * w, secs, w, label=name, color=col)
    for ref, lab in [(3600, "1 hour"), (24 * 3600, "1 day"), (year, "1 year"),
                     (1.38e10 * year, "age of universe")]:
        ax.axhline(ref, color=GREY, lw=0.6, ls="--")
        ax.text(len(rates) - 0.45, ref, lab, fontsize=8, va="bottom", color=GREY)
    ax.set_yscale("log"); ax.set_ylabel("average time to find key (s)")
    ax.set_xticks(x); ax.set_xticklabels(list(rates.keys()))
    ax.set_title("DES's 56-bit key is its weak point - why AES is recommended",
                 fontweight="bold")
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.22), ncol=3)
    fig.tight_layout()
    save(fig, "des_brute_force.png")
    return {k: dict(zip([r.replace("\n", " ") for r in rates], v)) for k, v in data.items()}


# --------------------------------------------------------------------------
def fig_architecture():
    fig, ax = plt.subplots(figsize=(10, 4.6))
    ax.set_xlim(0, 100); ax.set_ylim(0, 50); ax.axis("off")

    def box(x, y, w, h, title, lines, color):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.6",
                                    fc=color, ec="black", lw=1, alpha=0.9))
        ax.text(x + w / 2, y + h - 3, title, ha="center", va="top",
                fontweight="bold", fontsize=11)
        ax.text(x + w / 2, y + h - 8.5, "\n".join(lines), ha="center", va="top", fontsize=8.5)

    box(2, 14, 26, 30, "Laptop A - Sender", [
        "record 60 s voice / type text",
        "1. DES-CBC(payload, K, IV)",
        "2. RSA-OAEP(K, PubB)",
        "3. Sign SHA-256(hdr|EK|C), PrivA",
        "seq++ inside signed header"], "#d6e9f8")
    box(37, 14, 26, 30, "Laptop C - Attacker", [
        "MITM lab proxy  :9999",
        "passive: log ciphertext",
        "modify / replay / drop",
        "keysub: swap public keys",
        "scanner: ping own /24"], "#f9d9d4")
    box(72, 14, 26, 30, "Laptop B - Receiver", [
        "listen 0.0.0.0:12347",
        "3. Verify sig with PubA",
        "   check seq (replay)",
        "2. K = RSA-OAEP^-1(EK, PrivB)",
        "1. DES-CBC^-1 -> play / show"], "#d8f0df")
    kw = dict(arrowstyle="-|>", lw=1.6, color="black", mutation_scale=14)
    ax.annotate("", xy=(37, 32), xytext=(29, 32), arrowprops=kw)
    ax.annotate("", xy=(72, 32), xytext=(64, 32), arrowprops=kw)
    ax.text(33, 34, "TCP", ha="center", fontsize=8)
    ax.text(68, 34, "TCP", ha="center", fontsize=8)
    ax.annotate("", xy=(29, 22), xytext=(72, 22),
                arrowprops=dict(arrowstyle="-|>", lw=1, color=GREY, ls="--"))
    ax.text(50, 10.5, "handshake: PubB  ->  Sender,   PubA  ->  Receiver", ha="center",
            fontsize=8, color=GREY)
    ax.text(50, 6, "Frame on the wire:  [len][header: kind, seq, ts][RSA(K)][IV | DES-CBC(payload)][RSA signature]",
            ha="center", fontsize=9, family="monospace",
            bbox=dict(boxstyle="round", fc="#f4f4f4", ec=GREY))
    ax.text(50, 1, "Out-of-band check: both users compare key fingerprints on screen (defeats key substitution)",
            ha="center", fontsize=8.5, style="italic")
    ax.set_title("System architecture - one program, three roles, three cryptographic layers",
                 fontweight="bold")
    save(fig, "architecture.png")


# --------------------------------------------------------------------------
if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    results = {}
    fig_architecture()
    fig_waveform()
    results["pattern_attack"] = fig_ecb_vs_cbc()
    print("timing (this takes ~30-60 s because bulk RSA is slow - that's the point):")
    results["timing"] = fig_timing()
    results["sizes"] = fig_sizes()
    results["brute_force_seconds"] = fig_brute_force()
    with open(os.path.join(OUT, "results.json"), "w") as f:
        json.dump(results, f, indent=2)
    print("wrote", os.path.join(OUT, "results.json"))
