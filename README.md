# CS401 Secure Voice Messenger

A CS401 (Computer Security) course project. It sends an encrypted one-minute voice
message (or text) between laptops with **DES-CBC + RSA-OAEP + SHA-256/RSA
signatures**, and demonstrates man-in-the-middle cryptanalysis (passive, modify,
replay, drop, key substitution) on three laptops in a controlled lab.

| Folder | What's inside |
|--------|---------------|
| [`project/`](project/) | The Python desktop app, tests and figure generator. See [`project/README.md`](project/README.md) |
| [`docs/`](docs/) | Spec, test plan, 3-laptop demo script, slide outline, and the IEEE paper ([`docs/paper/paper.tex`](docs/paper/paper.tex)) |
| [`site/`](site/) | Static project website, deployed on Vercel |
| [`references/`](references/) | Course PDFs (kept locally, not committed) |

## Quick start

```bash
cd project
pip install -r requirements.txt
python -m unittest discover tests -v   # 25 tests
python -m gui.app                      # pick Sender / Receiver / Attacker
```

## Website (Vercel)

The desktop app itself (Tkinter, raw TCP sockets, microphone) can't run on
Vercel. Vercel hosts the **project website** in `site/` instead.
`vercel.json` is already configured: import this repo in Vercel with no build
command and output directory `site`, and it deploys as-is.

After regenerating charts (`python -m tools.make_figures`), copy them to the site:

```bash
cp project/assets/*.png site/figures/
```
