"""
CS401 Secure Audio Messenger - GUI entry point.

One program, run on all three laptops. At startup you pick a role:
  - Sender    : connect to a receiver (or to the MITM proxy) and send
                text or a voice note (tap to record, tap again to stop + send).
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

from crypto import secure_message, des_cipher
from network.sender import SenderSession
from network.receiver import ReceiverServer
from network import mitm_proxy, scanner
import audio_util

AUDIO_OK, AUDIO_REASON = audio_util.audio_available()

PORT = 12347
PROXY_PORT = 9999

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
            ("Sender", "Send a message or start a live call"),
            ("Receiver", "Receive messages / answer a live call"),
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
        self.recorder = None          # audio_util.Recorder while recording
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
        ctk.CTkLabel(self, text=f"Tip: use port {PORT} always. Target the Receiver's IP "
                     "for a direct link, or the Attacker's IP to go through the "
                     "man-in-the-middle (no port change).",
                     font=("Arial", 11), wraplength=500).pack()

        # DEMO toggle: use a tiny DES keyspace so the Attacker can brute-force
        # the key live. Off = normal secure key. Takes effect on next Connect.
        self.weak_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(self, text="Demo: weak DES key (let the attacker "
                        "brute-force it live)", variable=self.weak_var,
                        font=("Arial", 11)).pack(pady=(4, 0))

        self.fp_recv = FingerprintPanel(self, "Receiver key I received  (must match the Receiver's screen)")
        self.fp_recv.pack(fill="x", padx=10, pady=(8, 2))
        self.fp_mine = FingerprintPanel(self, "My own key  (Receiver's screen must show this as 'sender key')")
        self.fp_mine.pack(fill="x", padx=10, pady=2)

        # --- Text row: type and send (or press Enter) ---
        trow = ctk.CTkFrame(self, fg_color="transparent"); trow.pack(pady=(10, 4))
        self.text = ctk.CTkEntry(trow, width=330, placeholder_text="Type a text message")
        self.text.grid(row=0, column=0, padx=(0, 6))
        self.text.bind("<Return>", lambda _e: self.send_text())
        ctk.CTkButton(trow, text="Send", width=90, command=self.send_text).grid(row=0, column=1)

        # --- Voice row: one toggle button, WhatsApp style ---
        vrow = ctk.CTkFrame(self, fg_color="transparent"); vrow.pack(pady=4)
        if AUDIO_OK:
            self.voice_btn = ctk.CTkButton(vrow, text="\U0001F3A4  Record voice",
                                           width=200, fg_color="#1e8449",
                                           command=self.toggle_voice)
            self.voice_btn.grid(row=0, column=0, padx=4)
        else:
            self.voice_btn = None
            ctk.CTkLabel(vrow, text=f"(mic off: {AUDIO_REASON})", font=("Arial", 11),
                         text_color=AMBER, wraplength=300).grid(row=0, column=0, padx=4)
        ctk.CTkButton(vrow, text="Send WAV file", width=120,
                      command=self.send_wav_file).grid(row=0, column=1, padx=4)

        # --- Live call row ---
        self.call = None
        crow = ctk.CTkFrame(self, fg_color="transparent"); crow.pack(pady=(2, 4))
        self.call_btn = ctk.CTkButton(crow, text="\U0001F4DE  Live Call", width=160,
                                      fg_color="#2a6fb0", command=self.toggle_call)
        self.call_btn.grid(row=0, column=0, padx=4)
        self.call_status = ctk.CTkLabel(crow, text="(calls the Target IP above)",
                                        font=("Arial", 11), text_color=CYAN)
        self.call_status.grid(row=0, column=1, padx=6)

        self.log = LogBox(self, width=500, height=140); self.log.pack(pady=8, fill="both", expand=True)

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
                weak_bits = 16 if self.weak_var.get() else 0
                session = SenderSession(weak_key_bits=weak_bits)
                if weak_bits:
                    self.log.write("DEMO weak-key mode ON: DES key is only "
                                   f"2^{weak_bits} - brute-forceable.", "warn")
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

    def toggle_voice(self):
        """One button: first click starts recording, second click stops and
        sends. Any length of recording works (like a WhatsApp voice note)."""
        if self.recorder is None:
            self._start_recording()
        else:
            self._stop_and_send()

    def _start_recording(self):
        if not self.session:
            self.log.write("Connect first.", "warn"); return
        try:
            self.recorder = audio_util.Recorder()
            self.recorder.start()
        except Exception as e:
            self.recorder = None
            self.log.write(f"Cannot start the microphone: {e}", "bad"); return
        self.voice_btn.configure(text="⏹  Stop & send", fg_color="#c0392b")
        self.log.write("Recording... press the button again to stop and send.", "info")
        self._tick_timer()

    def _tick_timer(self):
        # Update the button with the elapsed seconds while recording.
        if self.recorder is not None and self.recorder.is_recording():
            secs = int(self.recorder.elapsed_seconds())
            self.voice_btn.configure(text=f"⏹  Stop & send  ({secs}s)")
            self.after(250, self._tick_timer)

    def _stop_and_send(self):
        rec = self.recorder
        self.recorder = None
        self.voice_btn.configure(text="\U0001F3A4  Record voice", fg_color="#1e8449")
        def job():
            try:
                wav = rec.stop()
            except Exception as e:
                self.log.write(f"Recording failed: {e}", "bad"); return
            if not wav:
                self.log.write("Nothing was recorded.", "warn"); return
            dur = audio_util.wav_duration_seconds(wav)
            self.log.write(f"Recorded {dur:.1f}s, encrypting and sending ...", "info")
            self._send(wav, secure_message.KIND_VOICE, f"{dur:.1f}s voice message")
        self._run_bg(job)

    # ---- live call (caller side) ----
    def toggle_call(self):
        if not AUDIO_OK:
            self.log.write("No microphone - a live call needs audio.", "warn"); return
        from network import voice_call
        if self.call is None:
            host = self.ip.get().strip()
            self.call_btn.configure(text="End call", fg_color="#922b21")
            self.call_status.configure(text=f"calling {host} ...")
            def job():
                try:
                    c = voice_call.CallEndpoint(on_log=lambda m: self.log.write(m, "info"))
                    self.call = c
                    fp = c.call(host, voice_call.CALL_PORT)
                    self.after(0, lambda: self.call_status.configure(text=f"in call with {host}"))
                    self.log.write(f"Call connected. Peer key {fp}. Compare it with the "
                                   "other screen (mismatch = someone in the middle).", "ok")
                except Exception as e:
                    self.call = None
                    self.log.write(f"Call failed: {e}", "bad")
                    self.after(0, lambda: self.call_btn.configure(
                        text="\U0001F4DE  Live Call", fg_color="#2a6fb0"))
                    self.after(0, lambda: self.call_status.configure(text="(calls the Target IP above)"))
            threading.Thread(target=job, daemon=True).start()
        else:
            try:
                self.call.hang_up()
            except Exception:
                pass
            self.call = None
            self.call_btn.configure(text="\U0001F4DE  Live Call", fg_color="#2a6fb0")
            self.call_status.configure(text="call ended")
            self.log.write("Call ended.", "info")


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

        # --- Live call row ---
        self.call = None
        crow = ctk.CTkFrame(self, fg_color="transparent"); crow.pack(pady=(0, 4))
        self.call_btn = ctk.CTkButton(crow, text="\U0001F4DE  Live Call (answer)", width=180,
                                      fg_color="#2a6fb0", command=self.toggle_call)
        self.call_btn.grid(row=0, column=0, padx=4)
        self.call_status = ctk.CTkLabel(crow, text="(press to wait for a call)",
                                        font=("Arial", 11), text_color=CYAN)
        self.call_status.grid(row=0, column=1, padx=6)

        self.log = LogBox(self, width=500, height=180); self.log.pack(pady=4, fill="both", expand=True)
        self._playing = False
        if AUDIO_OK:
            self.play_btn = ctk.CTkButton(self, text="▶  Play last voice",
                                          command=self._toggle_play)
            self.play_btn.pack(pady=6)
        else:
            self.play_btn = None

        self.fp_mine.set("generating RSA key ...")
        threading.Thread(target=self._start_server, daemon=True).start()

    # ---- live call (answering side) ----
    def toggle_call(self):
        if not AUDIO_OK:
            self.log.write("No microphone - a live call needs audio.", "warn"); return
        from network import voice_call
        if self.call is None:
            self.call_btn.configure(text="End call", fg_color="#922b21")
            self.call_status.configure(text="waiting for a call ...")
            def job():
                try:
                    c = voice_call.CallEndpoint(on_log=lambda m: self.log.write(m, "info"))
                    self.call = c
                    addr, fp = c.answer(voice_call.CALL_PORT)
                    self.after(0, lambda: self.call_status.configure(text=f"in call with {addr}"))
                    self.log.write(f"Call connected with {addr}. Peer key {fp}. Compare it "
                                   "with the Caller's screen (mismatch = MITM).", "ok")
                except Exception as e:
                    self.call = None
                    self.log.write(f"Call failed: {e}", "bad")
                    self.after(0, lambda: self.call_btn.configure(
                        text="\U0001F4DE  Live Call (answer)", fg_color="#2a6fb0"))
                    self.after(0, lambda: self.call_status.configure(text="(press to wait for a call)"))
            threading.Thread(target=job, daemon=True).start()
        else:
            try:
                self.call.hang_up()
            except Exception:
                pass
            self.call = None
            self.call_btn.configure(text="\U0001F4DE  Live Call (answer)", fg_color="#2a6fb0")
            self.call_status.configure(text="call ended")
            self.log.write("Call ended.", "info")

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

    def _toggle_play(self):
        """One button: play the last accepted voice, or stop it if playing."""
        if self._playing:
            self._playing = False
            audio_util.stop_playback()
            self.play_btn.configure(text="▶  Play last voice")
            return
        if not self._last_voice:
            self.log.write("No voice message received yet.", "warn"); return
        voice = self._last_voice
        try:
            dur = audio_util.wav_duration_seconds(voice)
        except Exception:
            dur = 0
        self._playing = True
        self.play_btn.configure(text="⏹  Stop")
        def job():
            try:
                audio_util.play_wav_async(voice)
            except Exception as e:
                self.log.write(f"Playback failed: {e}", "bad")
                self._playing = False
                self.after(0, lambda: self.play_btn.configure(text="▶  Play last voice"))
                return
            # Reset the button when playback finishes on its own.
            self.after(int(dur * 1000) + 300, self._reset_play)
        threading.Thread(target=job, daemon=True).start()

    def _reset_play(self):
        if self._playing:
            self._playing = False
            self.play_btn.configure(text="▶  Play last voice")


# ----------------------------------------------------------------------------
class AttackerScreen(ctk.CTkFrame):
    """Two clear attacks instead of five jargon modes:
    - Passive (listen): forward + log; play the ciphertext as noise; try a
      live brute-force of the DES key (works if the Sender is in weak-key demo).
    - Active (take over): swap the public keys at the handshake, read/hear the
      real message, and inject your OWN text or voice that the receiver accepts.
    """

    def __init__(self, master):
        super().__init__(master)
        self.proxy = None
        self.target = None
        self._my_ip = scanner.local_ip()
        self._last_body = None        # DES body (IV+ciphertext) of last message
        self._stolen_voice = None     # last real voice decrypted (active)
        self._attack = "passive_view"
        self.inject_recorder = None
        self._noise_playing = False
        self._real_playing = False
        self._brute_stop = False

        ctk.CTkLabel(self, text="Attacker  (MITM lab proxy)",
                     font=("Arial", 20, "bold")).pack(pady=(4, 0))
        ctk.CTkLabel(self, text=f"Tell the Sender to connect to  {self._my_ip}:{PORT}  "
                     "(same port as the Receiver - no port change needed)",
                     font=("Arial", 12), text_color=CYAN).pack()

        # --- Step 1: scan + pick the receiver ---
        ctk.CTkLabel(self, text="1.  Find the devices, then click the Receiver",
                     font=("Arial", 12, "bold")).pack(anchor="w", padx=12, pady=(6, 0))
        top = ctk.CTkFrame(self, fg_color="transparent"); top.pack(fill="x", padx=12)
        self.scan_btn = ctk.CTkButton(top, text="Scan network", width=110, command=self.scan)
        self.scan_btn.grid(row=0, column=0, pady=2)
        self.progress = ctk.CTkProgressBar(top, width=170); self.progress.set(0)
        self.progress.grid(row=0, column=1, padx=8)
        self.target_lbl = ctk.CTkLabel(top, text="Target: none", text_color=AMBER)
        self.target_lbl.grid(row=0, column=2, padx=6)
        self.hosts_box = ctk.CTkScrollableFrame(self, height=74,
                                                label_text="Found devices (click the Receiver)")
        self.hosts_box.pack(fill="x", padx=12, pady=2)

        # --- Step 2: choose the attack ---
        ctk.CTkLabel(self, text="2.  Choose an attack, then Start",
                     font=("Arial", 12, "bold")).pack(anchor="w", padx=12, pady=(4, 0))
        self.attack_seg = ctk.CTkSegmentedButton(
            self, values=["Passive (listen)", "Active (take over)"],
            command=self._attack_changed)
        self.attack_seg.set("Passive (listen)")
        self.attack_seg.pack(padx=12, pady=2, fill="x")

        actrow = ctk.CTkFrame(self, fg_color="transparent"); actrow.pack(pady=3)
        ctk.CTkLabel(actrow, text="Listen port:").grid(row=0, column=0, padx=(0, 4))
        self.port_entry = ctk.CTkEntry(actrow, width=70); self.port_entry.insert(0, str(PORT))
        self.port_entry.grid(row=0, column=1, padx=(0, 10))
        self.start_btn = ctk.CTkButton(actrow, text="Start attack", width=110,
                                       fg_color="#1e8449", command=self.start)
        self.start_btn.grid(row=0, column=2, padx=4)
        ctk.CTkButton(actrow, text="Stop", width=70, fg_color="#922b21",
                      command=self.stop).grid(row=0, column=3, padx=4)

        # --- Passive tools (shown for the Passive attack) ---
        self.passive_box = ctk.CTkFrame(self)
        ctk.CTkLabel(self.passive_box, text="Listen to what passes, hear it, or crack "
                     "the DES key / a Wi-Fi password.", font=("Arial", 11),
                     text_color=AMBER, wraplength=480).pack(anchor="w", padx=8, pady=(6, 2))
        pr = ctk.CTkFrame(self.passive_box, fg_color="transparent"); pr.pack(pady=2)
        if AUDIO_OK:
            self.noise_btn = ctk.CTkButton(pr, text="▶ Play intercepted as noise",
                                           width=210, command=self._toggle_noise)
            self.noise_btn.grid(row=0, column=0, padx=4)
        pr2 = ctk.CTkFrame(self.passive_box, fg_color="transparent"); pr2.pack(pady=2)
        self.brute_btn = ctk.CTkButton(pr2, text="Brute-force DES key", width=170,
                                       command=self._brute)
        self.brute_btn.grid(row=0, column=0, padx=4)
        self.wifi_btn = ctk.CTkButton(pr2, text="Crack Wi-Fi password (sim)", width=190,
                                      command=self._wifi_sim)
        self.wifi_btn.grid(row=0, column=1, padx=4)

        # --- Live "attempts" panel: shows the guessing happening ---
        self._busy_sim = False
        panel = ctk.CTkFrame(self.passive_box)
        panel.pack(fill="x", padx=8, pady=(4, 2))
        self.attempts_lbl = ctk.CTkLabel(panel, text="Attempts: 0",
                                         font=("Consolas", 20, "bold"), text_color=CYAN)
        self.attempts_lbl.pack(anchor="w", padx=10, pady=(6, 0))
        self.guess_lbl = ctk.CTkLabel(panel, text="press a button above to start",
                                      font=("Consolas", 13))
        self.guess_lbl.pack(anchor="w", padx=10, pady=(0, 6))
        self.brute_progress = ctk.CTkProgressBar(panel, width=440); self.brute_progress.set(0)
        self.brute_progress.pack(anchor="w", padx=10, pady=(0, 8))

        # Appears enabled only after the brute-force recovers a voice clip.
        self._cracked_voice = None
        if AUDIO_OK:
            prow = ctk.CTkFrame(self.passive_box, fg_color="transparent"); prow.pack(pady=(2, 6))
            self.play_real_btn = ctk.CTkButton(prow, text="▶ Play real voice", width=150,
                                               command=self._toggle_real_voice)
            self.play_real_btn.grid(row=0, column=0, padx=4)
            self.cracked_btn = ctk.CTkButton(prow, text="▶ Play decrypted voice", width=190,
                                             state="disabled", command=self._toggle_cracked)
            self.cracked_btn.grid(row=0, column=1, padx=4)
            self._cracked_playing = False

        # --- Active tools (shown for the Active attack) ---
        self.active_box = ctk.CTkFrame(self)
        ctk.CTkLabel(self.active_box, text="You hold the keys: read the real message, "
                     "and send your own that the receiver accepts.",
                     font=("Arial", 11), text_color=AMBER, wraplength=480).pack(
                     anchor="w", padx=8, pady=(6, 2))
        ar = ctk.CTkFrame(self.active_box, fg_color="transparent"); ar.pack(pady=2)
        self.inject_text = ctk.CTkEntry(ar, width=250,
                                        placeholder_text="Type a message to send AS the sender")
        self.inject_text.grid(row=0, column=0, padx=4)
        self.inject_text.bind("<Return>", lambda _e: self._inject_text())
        ctk.CTkButton(ar, text="Send instead", width=110,
                      command=self._inject_text).grid(row=0, column=1, padx=4)
        ar2 = ctk.CTkFrame(self.active_box, fg_color="transparent"); ar2.pack(pady=(2, 6))
        if AUDIO_OK:
            self.inject_voice_btn = ctk.CTkButton(ar2, text="\U0001F3A4 Record voice to inject",
                                                  width=230, fg_color="#1e8449",
                                                  command=self._toggle_inject_voice)
            self.inject_voice_btn.grid(row=0, column=0, padx=4)

        self.passive_box.pack(fill="x", padx=12, pady=2)   # Passive is the default

        # --- Live-call MITM (works on the live voice call) ---
        self.call_proxy = None
        callf = ctk.CTkFrame(self); callf.pack(fill="x", padx=12, pady=(2, 2))
        ctk.CTkLabel(callf, text="Live call: relay it, listen, or take over the mic",
                     font=("Arial", 11), text_color=AMBER).pack(anchor="w", padx=8, pady=(4, 0))
        cr = ctk.CTkFrame(callf, fg_color="transparent"); cr.pack(pady=4)
        self.call_relay_btn = ctk.CTkButton(cr, text="Relay call", width=110,
                                            command=self._toggle_call_relay)
        self.call_relay_btn.grid(row=0, column=0, padx=4)
        self.call_listen_btn = ctk.CTkButton(cr, text="🔊 Listen: OFF", width=120,
                                             command=self._toggle_call_listen)
        self.call_listen_btn.grid(row=0, column=1, padx=4)
        self.call_takeover_btn = ctk.CTkButton(cr, text="🎤 Take over: OFF", width=150,
                                               fg_color="#922b21", command=self._toggle_call_takeover)
        self.call_takeover_btn.grid(row=0, column=2, padx=4)

        self.log = LogBox(self, width=500, height=100); self.log.pack(pady=4, fill="both", expand=True)
        self._add_host_button("127.0.0.1", localhost=True)

    # ---- live-call MITM -----------------------------------------------------
    def _toggle_call_relay(self):
        from network import voice_call
        if self.call_proxy is None:
            if not self.target:
                self.log.write("Pick the Receiver (Callee) from the list first.", "warn"); return
            try:
                self.call_proxy = voice_call.CallProxy(
                    self.target, on_log=lambda m: self.log.write(m, "bad"))
                self.call_proxy.start()
                self.call_relay_btn.configure(text="Stop relay", fg_color="#922b21")
                self.log.write(f"Call relay ON :{voice_call.CALL_PORT} -> callee {self.target}. "
                               f"Tell the Caller to Live Call {self._my_ip}.", "info")
            except OSError as e:
                self.call_proxy = None
                self.log.write(f"Cannot start call relay: {e}", "bad")
        else:
            try:
                self.call_proxy.stop()
            except Exception:
                pass
            self.call_proxy = None
            self.call_relay_btn.configure(text="Relay call", fg_color=["#3a7ebf", "#1f538d"])
            self.call_listen_btn.configure(text="🔊 Listen: OFF")
            self.call_takeover_btn.configure(text="🎤 Take over: OFF")
            self.log.write("Call relay stopped.", "info")

    def _toggle_call_listen(self):
        if not self.call_proxy:
            self.log.write("Start the call relay first.", "warn"); return
        self.call_proxy.listening = not self.call_proxy.listening
        self.call_listen_btn.configure(
            text=f"🔊 Listen: {'ON' if self.call_proxy.listening else 'OFF'}")

    def _toggle_call_takeover(self):
        if not self.call_proxy:
            self.log.write("Start the call relay first.", "warn"); return
        self.call_proxy.active = not self.call_proxy.active
        on = self.call_proxy.active
        self.call_takeover_btn.configure(text=f"🎤 Take over: {'ON' if on else 'OFF'}")
        self.log.write("TAKING OVER the call: the caller is cut, the callee hears YOU."
                       if on else "Released: the real caller is heard again.",
                       "bad" if on else "info")

    # ---- attack type switch -------------------------------------------------
    def _attack_changed(self, label):
        # Switching is free - no need to stop or reconnect. The attacker is
        # already "in the middle", so passive (listen) and active (take over)
        # are just two views of the same live session.
        if label.startswith("Passive"):
            self._attack = "passive_view"
            self.active_box.pack_forget()
            self.passive_box.pack(fill="x", padx=12, pady=2)
        else:
            self._attack = "active_view"
            self.passive_box.pack_forget()
            self.active_box.pack(fill="x", padx=12, pady=2)
        if self.proxy:
            self.log.write(f"Switched to {label} - no reconnect needed.", "info")

    # ---- host list ----------------------------------------------------------
    def _add_host_button(self, ip, me=False, localhost=False):
        label = ip
        if localhost:
            label = f"{ip}  (same laptop - testing)"
        elif me:
            label = f"{ip}  (me - the attacker)"
        ctk.CTkButton(self.hosts_box, text=label, anchor="w", height=24,
                      fg_color="transparent", border_width=1,
                      command=lambda: self._pick_host(ip)).pack(fill="x", pady=2)

    def _pick_host(self, ip):
        self.target = ip
        self.target_lbl.configure(text=f"Target: {ip}", text_color=GREEN)
        self.log.write(f"Target set to {ip}.", "info")

    def scan(self):
        self.scan_btn.configure(state="disabled", text="Scanning...")
        for w in self.hosts_box.winfo_children():
            w.destroy()
        def progress(done, total):
            self.after(0, lambda: self.progress.set(done / total))
        def worker():
            try:
                self.log.write("Scanning the network (ping only) ...", "info")
                me, hosts = scanner.scan_subnet(progress)
                self.log.write(f"Found {len(hosts)} device(s).", "info")
                def show():
                    self._add_host_button("127.0.0.1", localhost=True)
                    for h in hosts:
                        self._add_host_button(h, me=(h == me))
                self.after(0, show)
            finally:
                self.after(0, lambda: self.scan_btn.configure(state="normal", text="Scan network"))
        threading.Thread(target=worker, daemon=True).start()

    # ---- proxy lifecycle ----------------------------------------------------
    def _observe(self, direction, raw, note):
        tag = {"attack": "bad", "stolen": "bad", "error": "warn"}.get(direction)
        self.log.write(f"[{direction}] {note}", tag)
        if direction == "send->recv" and note.startswith("data msg"):
            try:
                self._last_body = secure_message.parse_message(raw[4:])["body"]
            except Exception:
                pass
        if direction == "stolen" and raw[:4] == b"RIFF":
            self._stolen_voice = raw

    def start(self):
        if self.proxy:
            self.log.write("Already running. Press Stop first.", "warn"); return
        if not self.target:
            self.log.write("Pick the Receiver from the list above first.", "warn"); return
        try:
            port = int(self.port_entry.get().strip())
        except ValueError:
            self.log.write("Listen port must be a number (12347).", "warn"); return
        try:
            # Always "break in" (key substitution) so the attacker is in the
            # middle from the start - then passive and active both work with no
            # reconnect and no port change.
            self.proxy = mitm_proxy.MitmProxy(
                self.target, receiver_port=PORT, listen_port=port,
                mode=mitm_proxy.KEYSUB, on_observe=self._observe)
            self.proxy.start(background=True)
            self.log.write(f"Attack ON. Tell the Sender to connect to "
                           f"{self._my_ip}:{port} (once). After it connects you can "
                           "listen and take over freely - no reconnect needed.", "info")
        except OSError as e:
            self.proxy = None
            self.log.write(f"Cannot start on port {port}: {e} "
                           "(on one laptop use a different port, e.g. 9999).", "bad")

    def stop(self):
        if self.proxy:
            self.proxy.stop(); self.proxy = None
            self.log.write("Attack stopped.", "info")

    # ---- passive tools ------------------------------------------------------
    def _toggle_noise(self):
        if self._noise_playing:
            self._noise_playing = False
            audio_util.stop_playback()
            self.noise_btn.configure(text="▶ Play intercepted as noise"); return
        if not self._last_body:
            self.log.write("No message intercepted yet - send one first.", "warn"); return
        wav = audio_util.bytes_to_noise_wav(self._last_body)
        dur = audio_util.wav_duration_seconds(wav)
        self._noise_playing = True
        self.noise_btn.configure(text="⏹ Stop noise")
        def job():
            try:
                audio_util.play_wav_async(wav)
            except Exception as e:
                self.log.write(f"Playback failed: {e}", "bad")
            self.after(int(dur * 1000) + 300, self._reset_noise)
        threading.Thread(target=job, daemon=True).start()

    def _reset_noise(self):
        self._noise_playing = False
        if AUDIO_OK:
            self.noise_btn.configure(text="▶ Play intercepted as noise")

    def _toggle_cracked(self):
        """Play the REAL voice recovered by brute force (clear audio, not noise).
        Enabled only after the key is cracked on a voice message."""
        if self._cracked_playing:
            self._cracked_playing = False
            audio_util.stop_playback()
            self.cracked_btn.configure(text="▶ Play decrypted voice"); return
        if not self._cracked_voice:
            self.log.write("Crack a voice message first (Brute-force DES key).", "warn"); return
        voice = self._cracked_voice
        try:
            dur = audio_util.wav_duration_seconds(voice)
        except Exception:
            dur = 0
        self._cracked_playing = True
        self.cracked_btn.configure(text="⏹ Stop")
        def job():
            try:
                audio_util.play_wav_async(voice)
            except Exception as e:
                self.log.write(f"Playback failed: {e}", "bad")
            self.after(int(dur * 1000) + 300, self._reset_cracked)
        threading.Thread(target=job, daemon=True).start()

    def _reset_cracked(self):
        self._cracked_playing = False
        if AUDIO_OK:
            self.cracked_btn.configure(text="▶ Play decrypted voice")

    def _brute(self):
        if not self._last_body:
            self.log.write("Intercept a message first (send one from the Sender).", "warn"); return
        if self.brute_btn.cget("text") == "Stop":
            self._brute_stop = True; return
        import time as _ts
        body = self._last_body
        self._brute_stop = False
        self.brute_btn.configure(text="Stop")
        def progress(done, total):
            # Show the live attempt counter and the key currently being tried.
            key_hex = des_cipher.weak_key_from_int(done, des_cipher.DEFAULT_WEAK_BITS).hex()
            self.after(0, lambda: self.brute_progress.set(done / total))
            self.after(0, lambda: self.attempts_lbl.configure(text=f"Attempts: {done:,}"))
            self.after(0, lambda: self.guess_lbl.configure(text=f"trying key {key_hex}"))
            _ts.sleep(0.02)   # small pause so the counter is visible on screen
        def job():
            import time as _t
            try:
                bits = des_cipher.DEFAULT_WEAK_BITS
                self.log.write(f"Brute-forcing DES over 2^{bits} keys "
                               f"({1 << bits:,}) ...", "info")
                t0 = _t.time()
                res = des_cipher.brute_force_cbc(body, bits, progress=progress,
                                                 should_stop=lambda: self._brute_stop)
                dt = _t.time() - t0
                if res is None:
                    if self._brute_stop:
                        self.log.write("Brute-force cancelled.", "warn")
                    else:
                        self.log.write(f"Key NOT found after {1 << bits:,} keys "
                                       f"({dt:.1f}s). Turn ON 'Demo: weak DES key' "
                                       "on the Sender and reconnect - a real "
                                       "56-bit key would take years.", "warn")
                else:
                    key, pt, tries = res
                    self.after(0, lambda: self.attempts_lbl.configure(
                        text=f"Attempts: {tries:,}", text_color=RED))
                    self.after(0, lambda: self.guess_lbl.configure(
                        text=f"KEY FOUND: {key.hex()}"))
                    if pt[:4] == b"RIFF":
                        self._stolen_voice = pt
                        self._cracked_voice = pt
                        if AUDIO_OK:
                            self.after(0, lambda: self.cracked_btn.configure(state="normal"))
                        self.log.write(f"CRACKED in {tries:,} tries ({dt:.1f}s)! "
                                       f"Recovered the VOICE clip ({len(pt):,} "
                                       "bytes). Press 'Play decrypted voice' to "
                                       "hear the real message.", "bad")
                    else:
                        txt = pt.decode("utf-8", "replace")
                        self.log.write(f"CRACKED in {tries:,} tries ({dt:.1f}s)! "
                                       f"Key={key.hex()}  Message: {txt!r}", "bad")
            except Exception as e:
                self.log.write(f"Brute-force error: {e}", "bad")
            finally:
                self.after(0, lambda: self.brute_btn.configure(text="Brute-force DES key"))
        self.attempts_lbl.configure(text="Attempts: 0", text_color=CYAN)
        threading.Thread(target=job, daemon=True).start()

    def _current_ssid(self):
        """Best-effort name of the Wi-Fi network THIS laptop is connected to
        (read-only; just reads the machine's own connection). None if unknown."""
        import platform, re, subprocess
        sysname = platform.system().lower()
        try:
            if "windows" in sysname:
                out = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                                     capture_output=True, text=True, timeout=4).stdout
                m = re.search(r"^\s*SSID\s*:\s*(.+)$", out, re.MULTILINE)
                return m.group(1).strip() if m else None
            if "darwin" in sysname:
                air = ("/System/Library/PrivateFrameworks/Apple80211.framework/"
                       "Versions/Current/Resources/airport")
                out = subprocess.run([air, "-I"], capture_output=True, text=True, timeout=4).stdout
                m = re.search(r"\bSSID:\s*(.+)$", out, re.MULTILINE)
                return m.group(1).strip() if m else None
            out = subprocess.run(["iwgetid", "-r"], capture_output=True, text=True, timeout=4).stdout.strip()
            return out or None
        except Exception:
            return None

    def _wifi_sim(self):
        """SIMULATION ONLY: show the attacker scan for Wi-Fi networks and then
        guess an 8-digit password, with the attempt counter rising live. It
        invents a secret password and guesses THAT; it does NOT touch any real
        Wi-Fi or router and captures nothing."""
        if self.wifi_btn.cget("text") == "Stop":
            self._wifi_stop = True; return
        import random as _r, time as _ts
        self._wifi_stop = False
        total = 100_000_000                       # 8-digit numeric space (10^8)
        secret_n = _r.randint(8_000_000, 95_000_000)   # the hidden password
        ssid = self._current_ssid() or "HomeWiFi_2.4G"
        others = ["TP-Link_5G", "WE_4F2A", "Orange-Home", "Vodafone-DSL", "ANDROID-AP"]
        networks = others[:2] + [ssid] + others[2:]
        self.wifi_btn.configure(text="Stop")
        self.attempts_lbl.configure(text="Scanning...", text_color=CYAN)
        self.log.write("SIMULATION ONLY (no real network is touched): scanning for "
                       "Wi-Fi networks ...", "info")

        def job():
            # Phase 1 - "scan" the air and list networks (the real one included).
            for net in networks:
                if self._wifi_stop:
                    break
                mine = net == ssid
                self.after(0, lambda n=net, m=mine: self.guess_lbl.configure(
                    text=f"found network: {n}" + ("   <- our network" if m else "")))
                self.after(0, lambda n=net, m=mine: self.log.write(
                    f"   found Wi-Fi: {n}" + ("   (the one we are on)" if m else ""), None))
                _ts.sleep(0.45)
            self.log.write(f"Target network: {ssid!r}  ->  cracking its password ...", "bad")
            self.after(0, lambda: self.guess_lbl.configure(text=f"target network: {ssid}"))
            _ts.sleep(0.5)

            # Phase 2 - brute force the password, counter rising live.
            frames = 170
            step = max(1, secret_n // frames)
            tried = 0
            while tried < secret_n and not self._wifi_stop:
                tried = min(tried + step, secret_n)
                g = f"{tried:08d}"
                self.after(0, lambda t=tried: self.attempts_lbl.configure(
                    text=f"Attempts: {t:,}", text_color=CYAN))
                self.after(0, lambda g=g: self.guess_lbl.configure(
                    text=f"trying {ssid} password: {g}"))
                self.after(0, lambda t=tried: self.brute_progress.set(t / total))
                _ts.sleep(0.03)
            if self._wifi_stop:
                self.log.write("Wi-Fi simulation stopped.", "warn")
            else:
                pw = f"{secret_n:08d}"
                self.after(0, lambda: self.attempts_lbl.configure(
                    text=f"Attempts: {secret_n:,}", text_color=RED))
                self.after(0, lambda: self.guess_lbl.configure(text=f"PASSWORD FOUND: {pw}"))
                self.log.write(f"Wi-Fi password CRACKED (simulation): network {ssid!r}, "
                               f"password {pw}, after {secret_n:,} attempts.", "bad")
            self.after(0, lambda: self.wifi_btn.configure(text="Crack Wi-Fi password (sim)"))
        threading.Thread(target=job, daemon=True).start()

    # ---- active tools -------------------------------------------------------
    def _inject_text(self):
        if not self.proxy:
            self.log.write("Start the attack first (press Start attack).", "warn"); return
        msg = self.inject_text.get()
        if not msg:
            return
        self.proxy.inject_message(msg.encode("utf-8"), secure_message.KIND_TEXT)

    def _toggle_inject_voice(self):
        if self.inject_recorder is None:
            if not self.proxy:
                self.log.write("Start the attack first (press Start attack).", "warn"); return
            try:
                self.inject_recorder = audio_util.Recorder(); self.inject_recorder.start()
            except Exception as e:
                self.inject_recorder = None
                self.log.write(f"Mic error: {e}", "bad"); return
            self.inject_voice_btn.configure(text="⏹ Stop & inject", fg_color="#c0392b")
            self.log.write("Recording a fake voice to inject...", "info")
        else:
            rec = self.inject_recorder; self.inject_recorder = None
            self.inject_voice_btn.configure(text="\U0001F3A4 Record voice to inject", fg_color="#1e8449")
            def job():
                wav = rec.stop()
                if not wav:
                    self.log.write("Nothing recorded.", "warn"); return
                self.proxy.inject_message(wav, secure_message.KIND_VOICE)
            threading.Thread(target=job, daemon=True).start()

    def _toggle_real_voice(self):
        if self._real_playing:
            self._real_playing = False
            audio_util.stop_playback()
            self.play_real_btn.configure(text="▶ Play real voice"); return
        if not self._stolen_voice:
            self.log.write("No real voice stolen yet (Active attack, then Sender sends a voice).", "warn"); return
        voice = self._stolen_voice
        dur = audio_util.wav_duration_seconds(voice)
        self._real_playing = True
        self.play_real_btn.configure(text="⏹ Stop")
        def job():
            try:
                audio_util.play_wav_async(voice)
            except Exception as e:
                self.log.write(f"Playback failed: {e}", "bad")
            self.after(int(dur * 1000) + 300, self._reset_real)
        threading.Thread(target=job, daemon=True).start()

    def _reset_real(self):
        self._real_playing = False
        if AUDIO_OK:
            self.play_real_btn.configure(text="▶ Play real voice")


# ----------------------------------------------------------------------------
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("CS401 Secure Audio Messenger")
        self.geometry("540x720")
        self.minsize(520, 600)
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
