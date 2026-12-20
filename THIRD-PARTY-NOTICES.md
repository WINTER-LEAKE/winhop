# Third-party notices

winhop itself is licensed under the MIT License (see `LICENSE`).

## Upstream credits

- **Opencode Unlimited** — original project by **Avatar (ShadowySphinX)**.
  `src/winhop_app.py` is derived from that work.
- **openhop 3.7.1** — the upstream project winhop was forked and rebranded from.
  Code in `src/` and `setup/` descends from openhop 3.7.1.

## Inter font (embedded)

`src/ui/index.html`, `src/ui/notify.html` and `src/ui/traymenu.html` embed the Inter
font (latin subset, WOFF2) so the UI works offline.

- Copyright (c) 2016 The Inter Project Authors (https://github.com/rsms/inter)
- Licensed under the SIL Open Font License, Version 1.1 — full text in `LICENSES/Inter-OFL.txt`

## Runtime dependencies (not bundled in this repository)

Installed with `pip`; each keeps its own license:

- pywebview, pythonnet, clr_loader
- pystray, Pillow, psutil, pywin32
- PyInstaller (build tool)
