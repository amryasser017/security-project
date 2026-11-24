"""
CS401 Secure Audio Messenger - GUI entry point.

One program, run on all three laptops. At startup you pick a role:
  - Sender    : connect to a receiver (or to the MITM proxy) and send
                text or a ~1-minute voice message.
  - Receiver  : listen, verify each message, and show ACCEPTED / REJECTED.
  - Attacker  : scan the lab subnet, run the MITM lab proxy in passive or
                active mode, and watch what it can and cannot do.

Built with CustomTkinter (pip install customtkinter). The crypto and network
logic lives in the crypto/ and network/ packages; this file is only the UI.

Threading rule: Tkinter widgets may only be touched from the GUI thread.
All slow work (RSA key generation, sockets, recording, scanning) runs in
background threads, and every widget update from those threads goes through
`self.after(0, ...)`, which queues it onto the GUI thread.

Run:  python -m gui.app      (from the project/ folder)
"""

import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import customtkinter as ctk
from tkinter import filedialog

from crypto import secure_message
from network.sender import SenderSession
from network.receiver import ReceiverServer
from network import mitm_proxy, scanner
import audio_util

AUDIO_OK, AUDIO_REASON = audio_util.audio_available()

PORT = 12347
PROXY_PORT = 9999
VOICE_SECONDS = 60

GREEN = "#2ecc71"
RED = "#e74c3c"
AMBER = "#f39c12"
CYAN = "#5dade2"

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


# ----------------------------------------------------------------------------
class LogBox(ctk.CTkTextbox):
    """A read-only, colour-tagged log that is safe to call from any thread."""

    def __init__(self, master, **kw):
        super().__init__(master, font=("Consolas", 12), wrap="word", **kw)
        for tag, color in [("ok", GREEN), ("bad", RED), ("warn", AMBER),
                           ("info", CYAN)]:
            self.tag_config(tag, foreground=color)
        self.configure(state="disabled")

    def write(self, msg, tag=None):
        def _do():
            self.configure(state="normal")
            self.insert("end", msg + "\n", tag)
            self.see("end")
            self.configure(state="disabled")
        self.after(0, _do)


class FingerprintPanel(ctk.CTkFrame):
    """Big, easy-to-read fingerprint display for the out-of-band check."""

    def __init__(self, master, title):
        super().__init__(master)
        ctk.CTkLabel(self, text=title, font=("Arial", 12)).pack(anchor="w", padx=10, pady=(6, 0))
        self.value = ctk.CTkLabel(self, text="-", font=("Consolas", 20, "bold"))
        self.value.pack(anchor="w", padx=10, pady=(0, 6))

    def set(self, fp, color=None):
        self.after(0, lambda: self.value.configure(
            text=fp, text_color=color or ("gray10", "gray90")))


class StatusBanner(ctk.CTkLabel):
    """Large coloured status line: ACCEPTED (green) / REJECTED (red)."""

    def __init__(self, master, text="Waiting ..."):
        super().__init__(master, text=text, font=("Arial", 18, "bold"),
                         corner_radius=8, height=44, fg_color="gray25")

    def set(self, text, color):
        self.after(0, lambda: self.configure(text=text, fg_color=color))


# ----------------------------------------------------------------------------
class RolePicker(ctk.CTkFrame):
    def __init__(self, master, on_pick):
        super().__init__(master)
        ctk.CTkLabel(self, text="CS401 Secure Audio Messenger",
                     font=("Arial", 26, "bold")).pack(pady=(40, 6))
        ctk.CTkLabel(self, text="DES-CBC  +  RSA-OAEP  +  SHA-256 / RSA signature",
                     font=("Arial", 14)).pack(pady=(0, 4))
        ctk.CTkLabel(self, text="Choose this laptop's role",
                     font=("Arial", 13)).pack(pady=(0, 24))
        for role, desc in [
            ("Sender", "Encrypt and send a message"),
            ("Receiver", "Receive, verify, and play"),
            ("Attacker", "MITM lab proxy (your own network)"),
        ]:
            ctk.CTkButton(self, text=f"{role}\n{desc}", height=70, width=320,
                          font=("Arial", 16, "bold"),
                          command=lambda r=role: on_pick(r)).pack(pady=8)
        if not AUDIO_OK:
            ctk.CTkLabel(self, text=f"Text-only mode: {AUDIO_REASON}",
                         font=("Arial", 11), text_color=AMBER,
                         wraplength=480).pack(pady=(20, 0))


# ----------------------------------------------------------------------------
class SenderScreen(ctk.CTkFrame):
    def __init__(self, master):
        super().__init__(master)
        self.session = None
        self.busy = False
        ctk.CTkLabel(self, text="Sender", font=("Arial", 22, "bold")).pack(pady=(6, 4))

        row = ctk.CTkFrame(self); row.pack(pady=4)
        ctk.CTkLabel(row, text="Target IP:").grid(row=0, column=0, padx=6, pady=6)
        self.ip = ctk.CTkEntry(row, width=150); self.ip.insert(0, "127.0.0.1")
        self.ip.grid(row=0, column=1, padx=6)
        ctk.CTkLabel(row, text="Port:").grid(row=0, column=2, padx=6)
        self.port = ctk.CTkEntry(row, width=70); self.port.insert(0, str(PORT))
        self.port.grid(row=0, column=3, padx=6)
        self.connect_btn = ctk.CTkButton(row, text="Connect", width=90, command=self.connect)
        self.connect_btn.grid(row=0, column=4, padx=6)
        ctk.CTkLabel(self, text=f"Tip: port {PORT} = direct to Receiver, "
                     f"port {PROXY_PORT} = through the Attacker's proxy",
                     font=("Arial", 11)).pack()

        self.fp_recv = FingerprintPanel(self, "Receiver key I received  (must match the Receiver's screen)")
        self.fp_recv.pack(fill="x", padx=10, pady=(8, 2))
        self.fp_mine = FingerprintPanel(self, "My own key  (Receiver's screen must show this as 'sender key')")
        self.fp_mine.pack(fill="x", padx=10, pady=2)

        self.text = ctk.CTkEntry(self, width=440, placeholder_text="Type a text message")
        self.text.pack(pady=(10, 4))
        self.text.bind("<Return>", lambda _e: self.send_text())
        btns = ctk.CTkFrame(self, fg_color="transparent"); btns.pack(pady=2)
        ctk.CTkButton(btns, text="Send text", command=self.send_text).grid(row=0, column=0, padx=4)
        ctk.CTkButton(btns, text="Send WAV file ...", command=self.send_wav_file).grid(row=0, column=1, padx=4)
        if AUDIO_OK:
            ctk.CTkButton(btns, text=f"Record {VOICE_SECONDS} s voice + send",
                          command=self.send_voice).grid(row=0, column=2, padx=4)
        else:
            ctk.CTkLabel(self, text=f"(microphone unavailable - {AUDIO_REASON})",
                         font=("Arial", 11), text_color=AMBER, wraplength=480).pack()

        self.log = LogBox(self, width=500, height=170); self.log.pack(pady=8, fill="both", expand=True)

    # Run fn in a background thread, one job at a time.
    def _run_bg(self, fn):
        if self.busy:
            self.log.write("Busy - wait for the current job to finish.", "warn"); return
        self.busy = True
        def wrapper():
            try:
                fn()
            finally:
                self.busy = False
        threading.Thread(target=wrapper, daemon=True).start()

    def connect(self):
        host, port = self.ip.get().strip(), self.port.get().strip()
        def job():
            try:
                if self.session:
                    self.session.close()
                self.log.write(f"Generating RSA-2048 key pair and connecting to {host}:{port} ...")
                session = SenderSession()
                fp = session.connect(host, int(port))
                self.session = session
                self.fp_recv.set(fp, CYAN)
                self.fp_mine.set(session.my_fingerprint(), CYAN)
                self.log.write("Connected. Read BOTH fingerprints aloud and compare "
                               "with the Receiver's screen (guards against key "
                               "substitution).", "ok")
            except Exception as e:
                self.log.write(f"Connect failed: {e}", "bad")
        self._run_bg(job)

    def _send(self, payload, kind, label):
        if not self.session:
            self.log.write("Connect first.", "warn"); return False
        try:
            size = self.session.send(payload, kind)
            self.log.write(f"Sent {label} (seq={self.session.seq}, "
                           f"{size:,} bytes on the wire, DES-CBC encrypted, signed).", "ok")
            return True
        except Exception as e:
            self.log.write(f"Send failed: {e}  (reconnect and try again)", "bad")
            return False

    def send_text(self):
        msg = self.text.get()
        if not msg:
            return
        self._run_bg(lambda: self._send(msg.encode("utf-8"),
                                        secure_message.KIND_TEXT, f"text {msg!r}"))

    def send_wav_file(self):
        path = filedialog.askopenfilename(filetypes=[("WAV audio", "*.wav")])
        if not path:
            return
        def job():
            try:
                wav = audio_util.load_wav_file(path)
            except OSError as e:
                self.log.write(f"Cannot read file: {e}", "bad"); return
            self._send(wav, secure_message.KIND_VOICE,
                       f"voice file {os.path.basename(path)}")
        self._run_bg(job)

    def send_voice(self):
        if not self.session:
            self.log.write("Connect first.", "warn"); return
        def job():
            try:
                self.log.write(f"Recording {VOICE_SECONDS} s ... speak now.", "info")
                wav = audio_util.record_wav_bytes(VOICE_SECONDS)
            except Exception as e:
                self.log.write(f"Recording failed: {e}", "bad"); return
            self.log.write("Recording finished, encrypting ...")
            self._send(wav, secure_message.KIND_VOICE, f"{VOICE_SECONDS} s voice message")
        self._run_bg(job)


# ----------------------------------------------------------------------------
class ReceiverScreen(ctk.CTkFrame):
    def __init__(self, master):
        super().__init__(master)
        self._last_voice = None
        ctk.CTkLabel(self, text="Receiver", font=("Arial", 22, "bold")).pack(pady=(6, 2))
        ctk.CTkLabel(self, text=f"Listening on 0.0.0.0:{PORT}   (this laptop's IP: "
                     f"{scanner.local_ip()})").pack()

        self.fp_mine = FingerprintPanel(self, "My public key  (Sender must see this same value)")
        self.fp_mine.pack(fill="x", padx=10, pady=(8, 2))
        self.fp_sender = FingerprintPanel(self, "Sender key I received  (must match the Sender's 'my own key')")
        self.fp_sender.pack(fill="x", padx=10, pady=2)

        self.banner = StatusBanner(self)
        self.banner.pack(fill="x", padx=10, pady=8)
        self.log = LogBox(self, width=500, height=220); self.log.pack(pady=4, fill="both", expand=True)
        if AUDIO_OK:
            ctk.CTkButton(self, text="Play last accepted voice", command=self._play).pack(pady=6)

        self.fp_mine.set("generating RSA key ...")
        threading.Thread(target=self._start_server, daemon=True).start()

    def _start_server(self):
        try:
            self.srv = ReceiverServer(on_message=self._on_msg, on_rejected=self._on_rej,
                                      on_handshake=self._on_hello, port=PORT)
            self.fp_mine.set(self.srv.public_fingerprint(), CYAN)
            self.srv.start(background=True)
            self.log.write("Ready. Waiting for the Sender to connect ...")
        except OSError as e:
            self.log.write(f"Cannot listen on port {PORT}: {e}", "bad")

    def _on_hello(self, fp, addr):
        self.fp_sender.set(fp, CYAN)
        self.banner.set("Connected - compare fingerprints", "gray25")
        self.log.write(f"Sender connected from {addr[0]}. Compare BOTH fingerprints "
                       "with the Sender's screen.", "info")

    def _on_msg(self, payload, header):
        kind = header.get("kind")
        seq = header.get("seq")
        if kind == secure_message.KIND_TEXT:
            text = payload.decode("utf-8", "replace")
            self.banner.set(f"ACCEPTED  seq={seq}", GREEN)
            self.log.write(f"ACCEPTED seq={seq}  text: {text}", "ok")
        else:
            self._last_voice = payload
            try:
                dur = f"{audio_util.wav_duration_seconds(payload):.1f} s, "
            except Exception:
                dur = ""
            self.banner.set(f"ACCEPTED  seq={seq}  (voice)", GREEN)
            self.log.write(f"ACCEPTED seq={seq}  voice: {dur}{len(payload):,} bytes"
                           + ("  -> press Play" if AUDIO_OK else ""), "ok")

    def _on_rej(self, reason, header):
        seq = header.get("seq", "?")
        self.banner.set(f"REJECTED  seq={seq}", RED)
        self.log.write(f"REJECTED seq={seq}  >>> {reason}", "bad")

    def _play(self):
        if not self._last_voice:
            self.log.write("No voice message received yet.", "warn"); return
        voice = self._last_voice
        def job():
            try:
                audio_util.play_wav_bytes(voice)
            except Exception as e:
                self.log.write(f"Playback failed: {e}", "bad")
        threading.Thread(target=job, daemon=True).start()


# ----------------------------------------------------------------------------
class AttackerScreen(ctk.CTkFrame):
    MODE_HELP = {
        mitm_proxy.PASSIVE: "Passive: forward + log. You only see ciphertext.",
        mitm_proxy.MODIFY: "Active: flip a ciphertext byte -> Receiver: Signature invalid.",
        mitm_proxy.DROP: "Active: swallow messages -> Receiver gets nothing.",
        mitm_proxy.REPLAY: "Active: send each message twice -> Receiver: Replay detected.",
        mitm_proxy.KEYSUB: "Active: swap public keys at handshake. Select BEFORE the "
                           "Sender connects. Detected only by fingerprint mismatch.",
    }

    def __init__(self, master):
        super().__init__(master)
        self.proxy = None
        self._stolen_voice = None
        ctk.CTkLabel(self, text="Attacker  (MITM lab proxy)",
                     font=("Arial", 22, "bold")).pack(pady=(6, 2))
        ctk.CTkLabel(self, text=f"Own lab network only. Point the Sender at "
                     f"{scanner.local_ip()}:{PROXY_PORT}.", font=("Arial", 12)).pack()

        top = ctk.CTkFrame(self); top.pack(pady=6)
        self.scan_btn = ctk.CTkButton(top, text="Scan my subnet", width=130, command=self.scan)
        self.scan_btn.grid(row=0, column=0, padx=6, pady=6)
        self.progress = ctk.CTkProgressBar(top, width=200); self.progress.set(0)
        self.progress.grid(row=0, column=1, padx=6)

        row = ctk.CTkFrame(self); row.pack(pady=4)
        ctk.CTkLabel(row, text="Real receiver IP:").grid(row=0, column=0, padx=6, pady=6)
        self.recv_ip = ctk.CTkEntry(row, width=150); self.recv_ip.insert(0, "127.0.0.1")
        self.recv_ip.grid(row=0, column=1, padx=6)
        ctk.CTkLabel(row, text="Mode:").grid(row=0, column=2, padx=6)
        self.mode = ctk.CTkOptionMenu(row, values=mitm_proxy.MODES, width=110,
                                      command=self._mode_changed)
        self.mode.grid(row=0, column=3, padx=6)

        self.help = ctk.CTkLabel(self, text=self.MODE_HELP[mitm_proxy.PASSIVE],
                                 font=("Arial", 12), text_color=AMBER, wraplength=500)
        self.help.pack(pady=2)

        btns = ctk.CTkFrame(self, fg_color="transparent"); btns.pack(pady=4)
        ctk.CTkButton(btns, text="Start proxy", fg_color="#1e8449",
                      command=self.start).grid(row=0, column=0, padx=4)
        ctk.CTkButton(btns, text="Stop proxy", fg_color="#922b21",
                      command=self.stop).grid(row=0, column=1, padx=4)
        if AUDIO_OK:
            ctk.CTkButton(btns, text="Play stolen voice",
                          command=self._play_stolen).grid(row=0, column=2, padx=4)

        self.log = LogBox(self, width=500, height=250); self.log.pack(pady=6, fill="both", expand=True)

    def _mode_changed(self, mode):
        self.help.configure(text=self.MODE_HELP[mode])
        if self.proxy:
            self.proxy.mode = mode  # takes effect on the next message
            self.log.write(f"Mode switched to {mode}.", "info")
            if mode == mitm_proxy.KEYSUB:
                self.log.write("keysub needs the Sender to RECONNECT to take effect.", "warn")

    def scan(self):
        self.scan_btn.configure(state="disabled")
        def progress(done, total):
            self.after(0, lambda: self.progress.set(done / total))
        def worker():
            try:
                self.log.write("Scanning local /24 (ping only) ...", "info")
                me, hosts = scanner.scan_subnet(progress)
                self.log.write(f"This machine: {me}")
                for h in hosts:
                    self.log.write(f"  live host: {h}" + ("  (me)" if h == me else ""))
                self.log.write(f"{len(hosts)} live host(s).", "info")
            finally:
                self.after(0, lambda: self.scan_btn.configure(state="normal"))
        threading.Thread(target=worker, daemon=True).start()

    def _observe(self, direction, raw, note):
        tag = {"attack": "bad", "stolen": "bad", "error": "warn"}.get(direction)
        self.log.write(f"[{direction}] {note}", tag)
        if direction == "stolen" and raw[:4] == b"RIFF":  # a decrypted WAV
            self._stolen_voice = raw

    def start(self):
        if self.proxy:
            self.log.write("Already running.", "warn"); return
        try:
            self.proxy = mitm_proxy.MitmProxy(
                self.recv_ip.get().strip(), receiver_port=PORT, listen_port=PROXY_PORT,
                mode=self.mode.get(), on_observe=self._observe)
            self.proxy.start(background=True)
            self.log.write(f"Proxy listening on :{PROXY_PORT} -> "
                           f"{self.recv_ip.get().strip()}:{PORT}, mode={self.mode.get()}.", "info")
        except OSError as e:
            self.proxy = None
            self.log.write(f"Cannot start proxy: {e}", "bad")

    def stop(self):
        if self.proxy:
            self.proxy.stop(); self.proxy = None
            self.log.write("Proxy stopped.", "info")

    def _play_stolen(self):
        if not self._stolen_voice:
            self.log.write("Nothing stolen yet (only possible in keysub mode).", "warn"); return
        voice = self._stolen_voice
        threading.Thread(target=lambda: audio_util.play_wav_bytes(voice), daemon=True).start()


# ----------------------------------------------------------------------------
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("CS401 Secure Audio Messenger")
        self.geometry("600x760")
        self.minsize(560, 640)
        self.current = None
        self._show(RolePicker(self, self.pick))

    def _show(self, frame):
        if self.current:
            self.current.destroy()
        self.current = frame
        frame.pack(fill="both", expand=True, padx=12, pady=12)

    def pick(self, role):
        self.title(f"CS401 Secure Audio Messenger - {role}")
        self._show({"Sender": SenderScreen, "Receiver": ReceiverScreen,
                    "Attacker": AttackerScreen}[role](self))


if __name__ == "__main__":
    App().mainloop()
