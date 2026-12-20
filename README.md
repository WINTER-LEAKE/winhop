# winhop

A Windows tray app that keeps OpenCode working on the free tier by routing it through
Cloudflare WARP and rotating the egress IP when the limit is hit.

This repository contains the full source for **winhop 1.0.0**. Built executables and
installers are distributed on the WINTER site; they are build outputs and are not committed
here.

winhop is a rebranded fork of **openhop 3.7.1**, which is based on the original
**"Opencode Unlimited" by Avatar (ShadowySphinX)**. See `THIRD-PARTY-NOTICES.md`.

- Source: `src/` (Python 3 + pywebview/WebView2 UI)
- Build: `winhop.spec` -> `dist/winhop.exe` (PyInstaller onefile)

## Layout

```
src/
  winhop_app.py         main window + JS API (was openhop_app.py)
  winhop_tray.py        tray icon, popups, settings (was openhop_tray.py)
  ouc_common.py         BRAND / VERSION / all paths
  rank.py               ranking client (opt-in uploads)
  rank_local.py         embedded ranking server on 127.0.0.1
  warp_keeper.py        worker: local proxy (default 127.0.0.1:41987)
  zen_guard.py          worker: watches OpenCode's log, rotates the IP
  ui/index.html         main window (SPA + i18n)
  ui/traymenu.html      tray popup
  ui/notify.html        toast popups
  assets/winhop.ico     app icon (monochrome W)
  assets/winhop-cover.png   chrome W, transparent background
setup/                  installer + uninstaller (PyInstaller onefile)
winhop.spec             main app build spec
version_info.txt        Windows version metadata
build.ps1               one-command build
```

## What the rebrand changed

| Thing | openhop | winhop |
|---|---|---|
| Brand `BRAND` | `openhop` | `winhop` -> state in `%LOCALAPPDATA%\winhop` |
| Window title | `openhop 3.7.1 . openhop.cfd` | `winhop 1.0.0 . winhop.cfd` |
| Tasks / mutexes | `openhop-Keeper` / `-Guard` | `winhop-Keeper` / `-Guard` |
| Modules | `openhop_app.py`, `openhop_tray.py` | `winhop_app.py`, `winhop_tray.py` |
| Palette | amber + colour status | black / white / grey only |
| Auto-update / notices | remote JSON | **off** |
| Worker lookup | `--worker keeper` only | also matches this build's own path |

Both apps can sit side by side (separate state dirs, tasks, mutexes), but do not run them
together: they fight over WARP and port 41987.

## Ranking

`src/rank_local.py` runs the same HTTP protocol `src/rank.py` speaks on a random loopback port
and stores everything in `%LOCALAPPDATA%\winhop\rank\local\rank.db`. That is what the Ranking
tab talks to: join, upload, rename, link another PC, leave, leaderboards.

Point `WINHOP_RANK_URL` at a real server (`http://host:port/api/rank`) to use that instead.

## Build

```powershell
python -m pip install -r requirements.txt
python -m PyInstaller winhop.spec --noconfirm --distpath dist --workpath build
```

Output: `dist\winhop.exe` (PyInstaller onefile, ~37 MB).

Or run `.\build.ps1`, which installs `requirements.txt` and runs the same command.

## Installer (optional, for other machines)

The per-user installer is built from `setup/` after `dist\winhop.exe` exists:

```powershell
python -m PyInstaller setup\uninstaller.spec --noconfirm --distpath dist --workpath build\uninstaller
python -m PyInstaller setup\setup.spec --noconfirm --distpath dist --workpath build\setup
```

Output: `dist\winhop-1.0.0-setup.exe` (and `dist\winhop-uninstall.exe`).

The installer:

- installs to `%LOCALAPPDATA%\Programs\winhop` (no admin, no UAC)
- adds Start Menu + optional desktop shortcuts
- registers an "Apps & features" entry with a real uninstaller
- leaves settings/logs in `%LOCALAPPDATA%\winhop` so they survive uninstall

Switches: `/S` silent install, `/uninstall` open the uninstaller, `/uninstall /S` silent uninstall
(add `/data` to also delete `%LOCALAPPDATA%\winhop`).

## First run

`winhop.exe` will:

- create `%LOCALAPPDATA%\winhop\` (scripts, bin shims, lane/guard/keeper state, logs)
- register the scheduled tasks `winhop-Keeper` and `winhop-Guard`
- add `%LOCALAPPDATA%\winhop\bin` to the user PATH
- optionally install Windows Defender Firewall kill-switch rules for OpenCode (`src/ouc_firewall.py`)

## License

winhop is open source under the MIT License (see `LICENSE`).
Third-party attribution and license texts are in `THIRD-PARTY-NOTICES.md` and `LICENSES/`.
