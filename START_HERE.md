# START HERE — CS401 Project Package

This ZIP contains a **working, tested scaffold** plus everything you need to
finish the project in Claude Code.

## What's inside
```
cs401_project/
  START_HERE.md               ← this file
  CLAUDE_CODE_PROMPT.md       ← the master prompt to paste into Claude Code
  project/                    ← the actual app (runnable now)
    CLAUDE.md                 ← rules Claude Code follows automatically
    README.md                 ← how to run it
    requirements.txt
    crypto/  network/  gui/  tests/  audio_util.py  assets/
  docs/
    SPEC.md                   ← full specification
    TEST_PLAN.md              ← unit + integration + acceptance tests
    DEMO_SCRIPT.md            ← step-by-step 3-laptop demo
    IEEE_PAPER_OUTLINE.md     ← paper outline for the IEEE template
  references/                 ← your 8 course chapters + rubric + templates
```

## Do this, in order
1. **Unzip** somewhere, e.g. `~/cs401_project`.
2. **Try it now** (optional sanity check), from the `project/` folder:
   ```bash
   pip install -r requirements.txt
   python -m unittest discover tests -v     # 13 tests should pass
   python -m gui.app                        # the app (pick a role)
   ```
3. **Open Claude Code** in the `cs401_project/` folder.
4. **Paste the prompt** from `CLAUDE_CODE_PROMPT.md` (the block under
   "PROMPT TO PASTE") as your first message. It tells Claude Code to read the
   scaffold and finish the project step by step.
5. Work through the 13 steps with Claude Code, test on three laptops using
   `docs/DEMO_SCRIPT.md`, then write the paper and slides.

## The one thing to confirm with your instructor
This project uses **DES to encrypt the message** and **RSA only to move the DES
key and sign messages**. That's the standard, realistic design and it makes the
attack demos strong. Just confirm your instructor is happy with "one cipher
(DES) + RSA for key exchange." Almost certainly yes.

## Keep it clean
- Run the attacker (MITM proxy) only on **your own** router/hotspot, with your
  **own** three laptops. It's a classroom simulation of an on-path attacker, not
  a tool to use on anyone else's network.
- Record only your own voice.
- Submit docs + slides **two days early** for the full submission-timing mark.
