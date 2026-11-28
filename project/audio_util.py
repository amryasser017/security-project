"""
Audio helpers for CS401: record a ~1-minute voice message, play one back, and
turn audio into bytes (to encrypt/send) and back.

We record to an in-memory WAV so the whole clip is sent as ONE message
(matching the rubric's "voice messages with about one minute length"), which is
much simpler than live streaming and works the same through the crypto layer.

Dependencies: sounddevice, soundfile, numpy
    pip install sounddevice soundfile numpy
(sounddevice needs PortAudio: on Linux `sudo apt install libportaudio2`.)

If the audio libraries or a microphone are unavailable (e.g. on a CI box), the
functions raise a clear error; the GUI checks audio_available() at startup and
falls back to text-only so the app still runs.
"""

import io

SAMPLE_RATE = 16000  # 16 kHz mono is plenty for speech and keeps size small
CHANNELS = 1


def audio_available():
    """Return (ok, reason). ok is True only if the audio libraries import AND
    PortAudio can see at least one input and one output device."""
    try:
        import numpy  # noqa: F401
        import soundfile  # noqa: F401
        import sounddevice as sd
    except Exception as e:  # ImportError, or OSError if PortAudio is missing
        return False, f"audio libraries unavailable ({e})"
    try:
        sd.query_devices(kind="input")
        sd.query_devices(kind="output")
    except Exception as e:
        return False, f"no microphone/speaker found ({e})"
    return True, "ok"


def record_wav_bytes(seconds: int = 60) -> bytes:
    """Record a FIXED number of seconds from the default microphone and return
    WAV-encoded bytes. (Kept for the CLI / tests; the GUI uses Recorder below.)"""
    import sounddevice as sd

    frames = sd.rec(int(seconds * SAMPLE_RATE), samplerate=SAMPLE_RATE,
                    channels=CHANNELS, dtype="int16")
    sd.wait()
    return samples_to_wav_bytes(frames)


class Recorder:
    """Press-to-start / press-to-stop microphone recorder (WhatsApp style).

    Usage:
        rec = Recorder(); rec.start()      # begins capturing
        ...                                 # user talks for any length
        wav_bytes = rec.stop()              # returns the WAV, or b'' if empty

    It uses a non-blocking sounddevice InputStream and a callback that appends
    each audio block to a list, so the GUI thread is never blocked while
    recording. A hard cap (max_seconds) protects against a forgotten recording.
    """

    def __init__(self, max_seconds: int = 120):
        self.max_seconds = max_seconds
        self._stream = None
        self._blocks = []
        self._recording = False

    def is_recording(self) -> bool:
        return self._recording

    def start(self):
        import sounddevice as sd

        if self._recording:
            return
        self._blocks = []
        self._recording = True

        def _callback(indata, frames, time_info, status):
            # Copy the block (indata is reused by PortAudio) and stop if we hit
            # the safety cap.
            self._blocks.append(indata.copy())
            total = sum(len(b) for b in self._blocks)
            if total >= self.max_seconds * SAMPLE_RATE:
                self._recording = False
                raise sd.CallbackStop

        self._stream = sd.InputStream(samplerate=SAMPLE_RATE, channels=CHANNELS,
                                      dtype="int16", callback=_callback)
        self._stream.start()

    def elapsed_seconds(self) -> float:
        return sum(len(b) for b in self._blocks) / float(SAMPLE_RATE)

    def stop(self) -> bytes:
        """Stop recording and return the WAV bytes (b'' if nothing captured)."""
        import numpy as np

        self._recording = False
        if self._stream is not None:
            try:
                self._stream.stop()
                self._stream.close()
            except Exception:
                pass
            self._stream = None
        if not self._blocks:
            return b""
        samples = np.concatenate(self._blocks, axis=0)
        return samples_to_wav_bytes(samples)


def samples_to_wav_bytes(samples, sample_rate: int = SAMPLE_RATE) -> bytes:
    """Encode an int16 numpy array as WAV bytes (in memory)."""
    import soundfile as sf

    buf = io.BytesIO()
    sf.write(buf, samples, sample_rate, format="WAV", subtype="PCM_16")
    return buf.getvalue()


def wav_bytes_to_samples(wav_bytes: bytes):
    """Decode WAV bytes -> (int16 numpy array, sample_rate)."""
    import soundfile as sf

    return sf.read(io.BytesIO(wav_bytes), dtype="int16")


def play_wav_bytes(wav_bytes: bytes):
    """Play WAV-encoded bytes through the default speakers (blocking)."""
    import sounddevice as sd

    data, sr = wav_bytes_to_samples(wav_bytes)
    sd.play(data, sr)
    sd.wait()


def play_wav_async(wav_bytes: bytes):
    """Start playback without blocking; returns at once. Call stop_playback()
    to stop early. Used by the Receiver's Play/Stop toggle button."""
    import sounddevice as sd

    data, sr = wav_bytes_to_samples(wav_bytes)
    sd.play(data, sr)


def stop_playback():
    """Stop any audio currently playing (no-op if nothing is playing)."""
    import sounddevice as sd

    sd.stop()


def bytes_to_noise_wav(raw: bytes, sample_rate: int = SAMPLE_RATE) -> bytes:
    """Reinterpret arbitrary bytes (e.g. intercepted ciphertext) as 16-bit PCM
    samples and wrap them as a WAV, so the attacker can 'play the ciphertext'
    and hear that it is just white noise -> confidentiality holds."""
    import numpy as np

    n = (len(raw) // 2) * 2          # must be whole int16 samples
    if n == 0:
        raw = b"\x00\x00"; n = 2
    samples = np.frombuffer(raw[:n], dtype=np.int16)
    return samples_to_wav_bytes(samples, sample_rate)


def wav_duration_seconds(wav_bytes: bytes) -> float:
    data, sr = wav_bytes_to_samples(wav_bytes)
    return len(data) / float(sr)


def load_wav_file(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def save_wav_file(path: str, wav_bytes: bytes):
    with open(path, "wb") as f:
        f.write(wav_bytes)
