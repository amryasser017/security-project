# CS401 — 3-Laptop Demo Script (Final User Acceptance Test)

Run this on a router or phone **hotspot you own**, not the university Wi-Fi.
Campus networks usually block laptop-to-laptop traffic ("client isolation"),
and this demo should only run on your own network. Total time is about 15 minutes.

| Laptop | Role | Listens on | You will need its IP? |
|--------|------|-----------|------------------------|
| A | Sender | nothing | no |
| B | Receiver | TCP **12347** | **yes** (`RECEIVER_IP`) |
| C | Attacker (MITM lab proxy) | TCP **9999** | **yes** (`ATTACKER_IP`) |

---

## 0. The day before (all three laptops)

1. Copy the `project/` folder to each laptop. Python 3.10+ must be installed.
2. Install the dependencies:
   ```
   pip install -r requirements.txt
   ```
   - Linux only: `sudo apt-get install libportaudio2 python3-tk`
   - macOS: Python from python.org already includes Tk. Allow microphone
     access for Terminal when macOS asks.
3. Run the tests (all must say OK):
   ```
   python -m unittest discover tests -v
   ```
4. Check audio on laptop **A** and laptop **B**:
   ```
   python -c "import audio_util; print(audio_util.audio_available())"
   ```
   It must print `(True, 'ok')`. If not, the app still works in text mode and
   can send a pre-recorded file with **Send WAV file ...**. Keep a 60 s
   `backup.wav` on laptop A just in case.
5. Open the firewall for inbound TCP (on **B** for 12347, on **C** for 9999):
   - **Windows** (PowerShell as Administrator):
     ```
     New-NetFirewallRule -DisplayName "CS401" -Direction Inbound -Protocol TCP -LocalPort 12347,9999,12348 -Action Allow
     ```
     Also, when Windows first asks "allow Python on private networks?", click
     **Allow**. Make sure the hotspot is set to **Private** network, not Public.
   - **Linux (ufw):** `sudo ufw allow 12347/tcp && sudo ufw allow 9999/tcp && sudo ufw allow 12348/tcp`
   - **macOS:** click **Allow** when asked to accept incoming connections.

## 1. Connect and find IPs

1. Connect all three laptops to the same hotspot.
2. On each laptop, find its IP:
   - Windows: `ipconfig` → "IPv4 Address" of the Wi-Fi adapter
   - Linux: `ip -4 addr` / macOS: `ipconfig getifaddr en0`
   - The Receiver and Attacker screens also show the laptop's IP.
3. Write down `RECEIVER_IP = ________` and `ATTACKER_IP = ________`.
4. Quick reachability check from A: `ping RECEIVER_IP` and `ping ATTACKER_IP`.
   (Windows blocks ping by default. If ping fails but the app connects, ignore it.)

## 2. Baseline: direct connection, no attacker (laptops A and B)

1. **B:** `python -m gui.app` → **Receiver**. Wait for the fingerprint to appear.
2. **A:** `python -m gui.app` → **Sender**. Target = `RECEIVER_IP`, Port =
   **12347** → **Connect**.
3. **Fingerprint check.** Read both values aloud:
   - "Receiver key I received" on A = "My public key" on B ✔
   - "My own key" on A = "Sender key I received" on B ✔
4. Send a text message → B shows a **green ACCEPTED** with the text.
5. Click **🎤 Record voice**, talk for a bit, then click **⏹ Stop & send**
   (any length works, like a WhatsApp voice note). B shows **ACCEPTED (voice)** →
   click **▶ Play last voice** (click it again to stop).

## 3. Start the attacker (laptop C)

1. **C:** `python -m gui.app` → **Attacker**.
2. Click **Scan network**. The devices it finds appear as a clickable list.
   **Click the Receiver laptop's IP** in that list → "Target: RECEIVER_IP" turns green.
   (Windows laptops may not answer ping; if the Receiver doesn't show up, click
   `127.0.0.1` only when testing on one laptop, otherwise retry the scan or use a
   phone hotspot.)
3. Mode = **passive** → **Start**.
4. **A:** change Target to `ATTACKER_IP`, Port to **9999**, then **Connect**
   (this reconnects through the proxy).
5. Fingerprints still match (step 2.3) — a passive relay cannot change keys.

## 4. Passive attack (listen) — rubric "Passive Hacking"

On **C**, the attack picker has only two choices: **Passive (listen)** and
**Active (take over)**. Leave it on **Passive (listen)** and press **Start attack**.

1. **A:** send text, then record a voice note and send it.
2. **B:** both are ACCEPTED and the voice plays normally.
3. **C:** the log shows each frame and the first bytes of ciphertext, e.g.
   `Ciphertext: 83 63 36 5b 08 5a ...` — no readable text, no audio.
4. **C:** click **Play intercepted as noise** — the voice is pure white noise.
   This is the live version of `assets/waveform_vs_ciphertext.png`.
5. **C (optional, integrity):** click **Corrupt next message**, then send one
   more text from A → **B shows red REJECTED — Signature invalid**. (Crypto
   detects tampering.)
6. **Say:** "The attacker sees every packet, but DES-CBC keeps the content
   secret, and any change is detected by the signature."

## 5. Brute-force the DES key (optional, strong) — rubric "Cryptanalysis"

Real 56-bit DES would take years (`assets/des_brute_force.png`), so we show a
scaled-down live version:

1. **A:** tick **Demo: weak DES key** (top of the Sender), then **Connect** again.
2. **A:** send a text (or voice).
3. **C (Passive):** click **Brute-force DES key**. In a few seconds the log
   shows **CRACKED ... Message: '...'** — the attacker recovered the key and read
   the message by trying every key.
4. **Say:** "A small key space is breakable by brute force. DES's 56-bit key is
   the real weakness; AES-128 would be out of reach."
5. Untick **Demo: weak DES key** and reconnect for the rest of the demo.

## 6. Active attack (take over) — rubric "Active Hacking"

1. **C:** press **Stop**, switch the picker to **Active (take over)**, press
   **Start attack**.
2. **A:** click **Connect** again (a fresh handshake is needed).
3. **A:** send the text "meet at 5pm", then record and send a voice note.
4. **Show the attacker reading everything:**
   - C's log (red): `KEYSUB: stolen DES key ... -> plaintext: 'meet at 5pm'`.
   - C: click **Play real voice** — the attacker hears A's actual voice note.
5. **Show the attacker rewriting the conversation:**
   - C: type a message in the inject box and click **Send instead** →
     **B shows it as ACCEPTED**, as if A sent it.
   - C: click **Record voice to inject**, speak, **Stop & inject** →
     **B accepts the attacker's voice** as genuine.
6. **Show the detection:** compare the fingerprints aloud — they do **not**
   match (A's "Receiver key" ≠ B's "My public key", and A's "My own key" ≠ B's
   "Sender key"). This mismatch is the only thing that reveals the attack.
7. **Say:** "Once the public keys aren't authenticated, the attacker doesn't
   just listen — he controls the whole conversation. Comparing fingerprints (or
   certificates/PKI in production) is what stops this."

## 7. Record the results (fill in on the day)

| # | Test | Expected | Actual (✔/✘) | Screenshot file |
|---|------|----------|--------------|-----------------|
| 1 | Direct text | ACCEPTED | | |
| 2 | Direct 60 s voice | ACCEPTED + plays | | |
| 3 | Passive — text + voice | ACCEPTED, C sees ciphertext only | | |
| 4 | Corrupt next message | REJECTED — Signature invalid | | |
| 5 | Brute-force (weak-key demo) | key cracked, message read | | |
| 6 | Active: read real text + voice | attacker shows plaintext, plays real voice | | |
| 7 | Active: inject text + voice | B accepts the attacker's message | | |
| 8 | Fingerprints during active | mismatch on both screens | | |

## 8. Troubleshooting

| Symptom | Fix |
|---------|-----|
| `Connect failed: timed out` | Wrong IP, firewall not open (step 0.5), or the hotspot has client isolation — use a phone hotspot or a home router |
| `Connect failed: Connection refused` | Receiver/proxy not started yet, or wrong port (12347 direct, 9999 proxy) |
| Proxy log: `cannot reach receiver` | Wrong device picked as Target on C, or B's firewall |
| `Cannot listen on port 12347` | Another copy of the Receiver is already running — close it |
| Voice button missing | audio is off — allow the microphone, or use **Send WAV file** |
| keysub does nothing | Select keysub **before** pressing Connect on A |

## 9. Capture for submission
- Screen-record the whole run (OBS / Xbox Game Bar / QuickTime). Cut a short GIF
  of the keysub moment for the slides.
- Take a screenshot of every ACCEPTED/REJECTED result in the table above.
- Regenerate charts on any laptop: `python -m tools.make_figures` → `assets/`.
