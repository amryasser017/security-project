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

from crypto import secure_message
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
        ctk.CTkLabel(self, text=f"Tip: port {PORT} = direct to Receiver, "
                     f"port {PROXY_PORT} = through the Attacker's proxy",
                     font=("Arial", 11)).pack()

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

        self.log = LogBox(self, width=500, height=150); self.log.pack(pady=8, fill="both", expand=True)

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
        self.log = LogBox(self, width=500, height=200); self.log.pack(pady=4, fill="both", expand=True)
        self._playing = False
        if AUDIO_OK:
            self.play_btn = ctk.CTkButton(self, text="▶  Play last voice",
                                          command=self._toggle_play)
            self.play_btn.pack(pady=6)
        else:
            self.play_btn = None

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
        self._my_ip = scanner.local_ip()
        self.target = None            # the chosen receiver IP
        ctk.CTkLabel(self, text="Attacker  (MITM lab proxy)",
                     font=("Arial", 22, "bold")).pack(pady=(6, 0))
        ctk.CTkLabel(self, text=f"Tell the Sender to connect to  {self._my_ip}:{PROXY_PORT}",
                     font=("Arial", 12), text_color=CYAN).pack(pady=(0, 4))

        # --- Step 1: find the devices on the network ---
        ctk.CTkLabel(self, text="1.  Find the devices on the network",
                     font=("Arial", 13, "bold")).pack(anchor="w", padx=12)
        top = ctk.CTkFrame(self, fg_color="transparent"); top.pack(fill="x", padx=12)
        self.scan_btn = ctk.CTkButton(top, text="Scan network", width=120, command=self.scan)
        self.scan_btn.grid(row=0, column=0, pady=4)
        self.progress = ctk.CTkProgressBar(top, width=240); self.progress.set(0)
        self.progress.grid(row=0, column=1, padx=10)

        # Scrollable list of found hosts; each one is a button you click to target it.
        self.hosts_box = ctk.CTkScrollableFrame(self, height=110,
                                                label_text="Found devices (click the Receiver)")
        self.hosts_box.pack(fill="x", padx=12, pady=(2, 6))

        # --- Step 2: choose what to do, then start ---
        ctk.CTkLabel(self, text="2.  Choose an attack and start",
                     font=("Arial", 13, "bold")).pack(anchor="w", padx=12)
        row = ctk.CTkFrame(self, fg_color="transparent"); row.pack(fill="x", padx=12)
        self.target_lbl = ctk.CTkLabel(row, text="Target: (none - click a device above)",
                                       font=("Arial", 12), text_color=AMBER)
        self.target_lbl.grid(row=0, column=0, padx=(0, 10), sticky="w")
        self.mode = ctk.CTkOptionMenu(row, values=mitm_proxy.MODES, width=110,
                                      command=self._mode_changed)
        self.mode.grid(row=0, column=1)
        self.start_btn = ctk.CTkButton(row, text="Start", width=80, fg_color="#1e8449",
                                       command=self.start)
        self.start_btn.grid(row=0, column=2, padx=4)
        ctk.CTkButton(row, text="Stop", width=70, fg_color="#922b21",
                      command=self.stop).grid(row=0, column=3)

        self.help = ctk.CTkLabel(self, text=self.MODE_HELP[mitm_proxy.PASSIVE],
                                 font=("Arial", 12), text_color=AMBER, wraplength=500)
        self.help.pack(pady=2)
        if AUDIO_OK:
            ctk.CTkButton(self, text="Play stolen voice (keysub only)",
                          command=self._play_stolen).pack(pady=(0, 2))

        self.log = LogBox(self, width=500, height=150); self.log.pack(pady=6, fill="both", expand=True)

        # On one laptop everything is 127.0.0.1, so offer it right away.
        self._add_host_button("127.0.0.1", localhost=True)

    def _mode_changed(self, mode):
        self.help.configure(text=self.MODE_HELP[mode])
        if self.proxy:
            self.proxy.mode = mode  # takes effect on the next message
            self.log.write(f"Mode switched to {mode}.", "info")
            if mode == mitm_proxy.KEYSUB:
                self.log.write("keysub needs the Sender to RECONNECT to take effect.", "warn")

    def _add_host_button(self, ip, me=False, localhost=False):
        label = ip
        if localhost:
            label = f"{ip}  (same laptop - testing)"
        elif me:
            label = f"{ip}  (me - the attacker)"
        btn = ctk.CTkButton(self.hosts_box, text=label, anchor="w", height=26,
                            fg_color="transparent", border_width=1,
                            command=lambda: self._pick_host(ip))
        btn.pack(fill="x", pady=2)

    def _pick_host(self, ip):
        """Click a device in the list to make it the attack target."""
        self.target = ip
        self.target_lbl.configure(text=f"Target: {ip}", text_color=GREEN)
        self.log.write(f"Target set to {ip}. Now pick a mode and press Start.", "info")

    def scan(self):
        self.scan_btn.configure(state="disabled", text="Scanning...")
        for w in self.hosts_box.winfo_children():  # clear old results
            w.destroy()
        def progress(done, total):
            self.after(0, lambda: self.progress.set(done / total))
        def worker():
            try:
                self.log.write("Scanning the network (ping only) ...", "info")
                me, hosts = scanner.scan_subnet(progress)
                self.log.write(f"Found {len(hosts)} device(s) on your network.", "info")
                def show():
                    self._add_host_button("127.0.0.1", localhost=True)
                    for h in hosts:
                        self._add_host_button(h, me=(h == me))
                self.after(0, show)
            finally:
                self.after(0, lambda: self.scan_btn.configure(
                    state="normal", text="Scan network"))
        threading.Thread(target=worker, daemon=True).start()

    def _observe(self, direction, raw, note):
        tag = {"attack": "bad", "stolen": "bad", "error": "warn"}.get(direction)
        self.log.write(f"[{direction}] {note}", tag)
        if direction == "stolen" and raw[:4] == b"RIFF":  # a decrypted WAV
            self._stolen_voice = raw

    def start(self):
        if self.proxy:
            self.log.write("Already running. Stop it first to change target.", "warn"); return
        if not self.target:
            self.log.write("Pick the Receiver device from the list above first.", "warn"); return
        try:
            self.proxy = mitm_proxy.MitmProxy(
                self.target, receiver_port=PORT, listen_port=PROXY_PORT,
                mode=self.mode.get(), on_observe=self._observe)
            self.proxy.start(background=True)
            self.log.write(f"Proxy ON :{PROXY_PORT} -> {self.target}:{PORT}, "
                           f"mode={self.mode.get()}. Point the Sender at "
                           f"{self._my_ip}:{PROXY_PORT}.", "info")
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
