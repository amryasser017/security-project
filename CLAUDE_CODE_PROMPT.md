# Master Prompt for Claude Code — CS401 Secure Audio Messenger

Copy everything in the "PROMPT TO PASTE" block below into Claude Code as your
first message, from inside the unzipped project folder. The scaffold already
contains a working crypto core, networking, a MITM lab proxy, a GUI, and passing
tests — your job with Claude Code is to finish, polish, test on real laptops, and
produce the paper + slides.

---

## PROMPT TO PASTE

> I'm a 4th-year Computer Science student. This is my CS401 (Computer Security)
> course project. The repo already has a working Python scaffold — read it all
> before changing anything: `README.md`, everything under `project/`, and
> everything under `docs/` (especially `docs/SPEC.md`, `docs/TEST_PLAN.md`, and
> `docs/DEMO_SCRIPT.md`). The reference course PDFs are in `references/`.
>
> **What the project is.** A desktop app (Python + CustomTkinter) run on three
> laptops: a Sender, a Receiver, and an Attacker. The Sender encrypts a message
> (text or a ~1-minute voice clip) and sends it to the Receiver over a TCP
> socket. The Attacker runs a man-in-the-middle **lab proxy** — an explicit relay
> the Sender is pointed at, on our own network, for the course's cryptanalysis
> requirement — to demonstrate passive and active attacks and show the
> cryptographic protections working.
>
> **Algorithms (don't change this design).** DES (CBC) encrypts the message;
> RSA (OAEP) transports the DES session key and RSA signatures (SHA-256) protect
> integrity/authenticity. This is the standard hybrid approach — matches the
> course's own implementation note (symmetric for data, asymmetric for key
> exchange). RSA is NOT used to encrypt the audio directly (too large/slow).
>
> **Scope and conduct.** Keep the attacker strictly a controlled lab simulation:
> an explicit proxy, on our own three machines and our own router/hotspot. Do not
> add ARP spoofing, packet sniffing of other people's traffic, or anything that
> touches a device we don't control. Keep the tone and features normal and
> simple — a clean GUI and a clear demo, not an over-engineered attack toolkit.
>
> **Work in this order, and run the tests after every step:**
>
> 1. **Read & verify the scaffold.** Run `python -m unittest discover tests -v`.
>    All 13 tests (8 unit + 5 integration) must pass. Fix anything that doesn't
>    on your machine. Summarize what each module does back to me.
> 2. **Crypto core review.** Confirm `crypto/des_cipher.py`,
>    `rsa_keyexchange.py`, and `secure_message.py` are correct and well
>    commented. Add any missing unit cases so we have **at least 5 clearly
>    documented unit tests** (the rubric requires ≥5 case studies). We currently
>    have 8 — keep them meaningful.
> 3. **Local end-to-end (one machine).** Run Receiver and Sender on localhost via
>    the CLIs, then through the GUI. Confirm a text message goes end to end.
> 4. **Voice path.** Make sure `audio_util.py` records ~60 s and the Receiver can
>    play back an accepted clip. If audio hardware/libraries are missing, the app
>    must fall back to text without crashing. Test record→encrypt→send→decrypt→play.
> 5. **MITM lab proxy — passive.** Route Sender → proxy → Receiver. Confirm the
>    message is still delivered and the proxy log shows only ciphertext (so
>    confidentiality holds). Add a waveform/spectrogram comparison of the
>    plaintext vs. the ciphertext-played-as-audio for the slides (a small
>    matplotlib PNG saved to `assets/` is fine).
> 6. **MITM lab proxy — active.** Confirm MODIFY → "Signature invalid", REPLAY →
>    "Replay detected", DROP → nothing delivered. Each must show the Receiver
>    rejecting with a clear reason.
> 7. **Key-substitution demo.** Add a documented demo (script or GUI toggle)
>    where the proxy swaps in its own RSA public key during the handshake, so the
>    DES key is exposed — and show that the **key fingerprint shown on both
>    screens no longer matches**, which is how the users detect it. This is the
>    strongest "why RSA signatures matter" moment; put it in the demo script.
> 8. **GUI polish.** Tidy the three screens, add clear status colors
>    (green ACCEPTED / red REJECTED), show the key fingerprints prominently, and
>    make sure nothing blocks the UI thread (long work runs in a background
>    thread — the scaffold already does this; keep it that way).
> 9. **Network scanner.** Confirm `network/scanner.py` lists the live hosts on
>    our own /24 so we can see the three laptops. Keep it ping-only.
> 10. **Three-laptop test.** Give me a precise checklist to run it on three real
>     laptops on one router/hotspot: find IPs, open the firewall for port 12347
>     (and 9999 for the proxy), start each role, and run every attack. This is
>     `docs/DEMO_SCRIPT.md` — update it with anything you learn.
> 11. **Integration tests.** Keep `tests/test_integration.py` green and add a
>     case for key substitution if feasible.
> 12. **Documentation.** Fill in `docs/IEEE_PAPER_OUTLINE.md` into a complete
>     draft I can paste into the IEEE Word/Overleaf template (in `references/`):
>     abstract, intro, threat model, math of DES & RSA (cite the course
>     chapters), architecture diagram, the hybrid protocol, each attack with
>     before/after results, a results table + charts, conclusion, future work,
>     references. Generate the charts (encryption-time comparison, message-size
>     breakdown) as PNGs in `assets/`.
> 13. **Slides.** Produce a 5–10 slide outline (title, authors, org, emails,
>     problem, model, architecture, tests, results, conclusion, future work,
>     references) with speaker notes, matching the rubric's "PowerPoint" row.
>
> **Rules:** keep every change small and tested; never break the passing tests;
> explain what you changed and why after each step; ask me before adding any new
> dependency or any feature beyond this list. Start with step 1 now.

---

## Reminders for you (the student), not for Claude Code

- The rubric in `references/` is from a prior year and asks for 3 algorithms and
  two-way voice; **your instructor said one algorithm is enough and one
  direction**. This project uses DES as the one required cipher and adds RSA only
  for key exchange + signatures. Ask your instructor to confirm "DES for the
  message, RSA for the key" is acceptable — it almost certainly is, and it makes
  the attack demos much stronger.
- Record only your own voice. Run the attacker only on your own network.
- Submit the documentation and slides **two days early** — that's a full mark on
  the rubric.
