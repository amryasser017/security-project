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
     New-NetFirewallRule -DisplayName "CS401" -Direction Inbound -Protocol TCP -LocalPort 12347,9999 -Action Allow
     ```
     Also, when Windows first asks "allow Python on private networks?", click
     **Allow**. Make sure the hotspot is set to **Private** network, not Public.
   - **Linux (ufw):** `sudo ufw allow 12347/tcp && sudo ufw allow 9999/tcp`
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

## 4. Passive attack (eavesdropping) — rubric "Passive Hacking"

1. **A:** send text, then a 60 s voice clip.
2. **B:** both are ACCEPTED and the voice plays normally.
3. **C:** the log shows each frame's size and the first bytes of ciphertext,
   e.g. `Ciphertext: 83 63 36 5b 08 5a ...`. There is no readable text and no audio.
4. **Say:** "The attacker sees every packet, but DES-CBC keeps the content
   secret. Here is what the voice sounds like to him" → show
   `assets/waveform_vs_ciphertext.png` (white noise) and
   `assets/ecb_vs_cbc.png` (why we chose CBC over ECB).

## 5. Active attacks — rubric "Active Hacking"

Switch the **Mode** on C while the proxy runs. The change applies to the next
message, so there is no need to reconnect for these three.

| Mode on C | Do on A | Expected on B | Why |
|-----------|---------|---------------|-----|
| **modify** | send a text | **red REJECTED — Signature invalid** | one ciphertext byte flipped → SHA-256 hash changes → RSA signature fails |
| **replay** | send a text | **green ACCEPTED**, then **red REJECTED — Replay detected** | sequence number inside the signed header was already used |
| **drop** | send a text | nothing arrives; C's log says DROPPED | availability attack: crypto can *detect* tampering, but cannot force delivery (mention in the discussion) |
| **passive** | send a text | ACCEPTED again | back to normal |

## 6. Key substitution — the strongest moment

1. **C:** set Mode = **keysub** (must be selected *before* A connects).
2. **A:** click **Connect** again (to `ATTACKER_IP:9999`).
3. **A:** send the text "meet at 5pm".
4. **Show the attack succeeding:**
   - C's log (red): `KEYSUB: stolen DES key 1a88... -> plaintext: 'meet at 5pm'`
   - B: **ACCEPTED** — the receiver is fooled, because the attacker re-signed
     the message with his own key.
5. **Show the detection:** compare the fingerprints aloud. They do **not** match:
   - "Receiver key I received" on A ≠ "My public key" on B
   - "My own key" on A ≠ "Sender key I received" on B
6. **Say:** "RSA is only as safe as the public key you use. The
   fingerprint comparison authenticates the keys out-of-band; in production a
   certificate (PKI) does this automatically."
7. Set C back to **passive**, reconnect A, and confirm the fingerprints match again.

## 7. Record the results (fill in on the day)

| # | Test | Expected | Actual (✔/✘) | Screenshot file |
|---|------|----------|--------------|-----------------|
| 1 | Direct text | ACCEPTED | | |
| 2 | Direct 60 s voice | ACCEPTED + plays | | |
| 3 | Passive — text + voice | ACCEPTED, C sees ciphertext only | | |
| 4 | Modify | REJECTED — Signature invalid | | |
| 5 | Replay | ACCEPTED then REJECTED — Replay | | |
| 6 | Drop | nothing delivered | | |
| 7 | Key substitution | plaintext stolen, fingerprints mismatch | | |
| 8 | Back to passive | fingerprints match | | |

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
