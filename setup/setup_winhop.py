"""winhop setup / uninstaller.

One-file installer: embeds dist\\winhop.exe, copies it to
%LOCALAPPDATA%\\Programs\\winhop, makes Start Menu + Desktop shortcuts and
registers a per-user uninstall entry (no admin rights, no UAC).

    winhop-setup.exe              install window
    winhop-setup.exe /S           silent install (desktop shortcut included)
    winhop-setup.exe /uninstall   remove (keeps %LOCALAPPDATA%\\winhop data)
"""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import winreg
from pathlib import Path

APP_NAME = "winhop"
APP_VERSION = "1.0.0"
PUBLISHER = "winhop"
EXE_NAME = "winhop.exe"
UNINST_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\winhop"

LOCAL = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
ROAMING = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
INSTALL_DIR = LOCAL / "Programs" / "winhop"
TARGET = INSTALL_DIR / EXE_NAME
UNINSTALLER = INSTALL_DIR / "uninstall.exe"
START_MENU = ROAMING / "Microsoft" / "Windows" / "Start Menu" / "Programs"
DESKTOP = Path(os.environ.get("USERPROFILE", Path.home())) / "Desktop"
STATE_DIR = LOCAL / "winhop"

CREATE_NO_WINDOW = 0x08000000

WEBVIEW2_GUID = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
WEBVIEW2_URL = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"


def payload() -> Path:
    """The bundled winhop.exe (inside the one-file setup) or a dev build next to the repo."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    for p in (base / EXE_NAME, Path(__file__).resolve().parent.parent / "dist" / EXE_NAME):
        if p.is_file():
            return p
    raise FileNotFoundError("winhop.exe payload is missing from the setup.")


def powershell(script: str) -> None:
    subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        creationflags=CREATE_NO_WINDOW,
        capture_output=True,
        timeout=60,
    )


def make_shortcut(link: Path, with_icon: bool = True) -> None:
    link.parent.mkdir(parents=True, exist_ok=True)
    ps = (
        f"$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{link}');"
        f"$s.TargetPath = '{TARGET}';"
        f"$s.WorkingDirectory = '{INSTALL_DIR}';"
        f"$s.Description = 'winhop {APP_VERSION}';"
        + (f"$s.IconLocation = '{TARGET},0';" if with_icon else "")
        + "$s.Save()"
    )
    powershell(ps)


def kill_app() -> None:
    subprocess.run(["taskkill", "/IM", EXE_NAME, "/F"], creationflags=CREATE_NO_WINDOW, capture_output=True)


def webview2_installed() -> bool:
    """True when Microsoft Edge WebView2 Runtime is installed (per-machine or per-user)."""
    keys = (
        (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_GUID}"),
        (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_GUID}"),
        (winreg.HKEY_CURRENT_USER, rf"SOFTWARE\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_GUID}"),
    )
    for hive, subkey in keys:
        try:
            with winreg.OpenKey(hive, subkey) as k:
                val, _ = winreg.QueryValueEx(k, "pv")
                if val and str(val).strip() not in ("0.0.0.0", "0"):
                    return True
        except OSError:
            continue
    # Runtime present without the EdgeUpdate key (offline/fixed-version installs).
    for base in (os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                 os.environ.get("ProgramFiles", r"C:\Program Files")):
        try:
            app = Path(base) / "Microsoft" / "EdgeWebView" / "Application"
            if app.is_dir() and any(c.is_dir() and (c / "msedgewebview2.exe").is_file() for c in app.iterdir()):
                return True
        except OSError:
            continue
    return False


def install_webview2(report=None) -> bool:
    """Download the official Evergreen Bootstrapper and install WebView2 silently.

    Runs unelevated on purpose: the bootstrapper then installs per-user, so winhop's no-UAC
    installer stays UAC-free. Returns True when the runtime is detected afterwards.
    """
    if webview2_installed():
        return True
    exe = Path(tempfile.gettempdir()) / "MicrosoftEdgeWebView2Setup.exe"
    try:
        if report:
            report("Downloading Microsoft Edge WebView2 Runtime…")
        req = urllib.request.Request(WEBVIEW2_URL, headers={"User-Agent": "winhop-setup"})
        with urllib.request.urlopen(req, timeout=60) as r, open(exe, "wb") as f:
            shutil.copyfileobj(r, f)
        if not exe.is_file() or exe.stat().st_size < 500_000:
            raise RuntimeError("the downloaded bootstrapper looks incomplete")
        if report:
            report("Installing Microsoft Edge WebView2 Runtime…")
        res = subprocess.run([str(exe), "/silent", "/install"], timeout=600,
                             creationflags=CREATE_NO_WINDOW, capture_output=True)
        for _ in range(30):
            if webview2_installed():
                return True
            time.sleep(0.5)
        raise RuntimeError(f"installer exited with code {res.returncode}")
    except Exception as exc:
        print(f"WebView2 install failed: {exc}", file=sys.stderr)
        if report:
            report("WebView2 install failed — download: https://aka.ms/webview2")
        return False
    finally:
        try:
            exe.unlink(missing_ok=True)
        except OSError:
            pass


def install(desktop_shortcut: bool, start_menu: bool, on_step=None) -> list[str]:
    steps: list[str] = []

    def step(msg: str) -> None:
        steps.append(msg)
        if on_step:
            try:
                on_step(msg)
            except Exception:
                pass

    step("Stopping a running copy…")
    kill_app()

    step(f"Creating {INSTALL_DIR}")
    INSTALL_DIR.mkdir(parents=True, exist_ok=True)

    step("Copying winhop.exe")
    src = payload()
    tmp = TARGET.with_suffix(".new")
    shutil.copy2(src, tmp)
    tmp.replace(TARGET)

    step("Copying the uninstaller")
    uninst_src = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent)) / "winhop-uninstall.exe"
    if uninst_src.is_file():
        try:
            tmpu = UNINSTALLER.with_suffix(".new")
            shutil.copy2(uninst_src, tmpu)
            tmpu.replace(UNINSTALLER)
        except Exception:
            pass

    if start_menu:
        step("Start Menu shortcut")
        make_shortcut(START_MENU / "winhop.lnk")
    else:
        for p in (START_MENU / "winhop.lnk",):
            p.unlink(missing_ok=True)

    if desktop_shortcut:
        step("Desktop shortcut")
        make_shortcut(DESKTOP / "winhop.lnk")
    else:
        (DESKTOP / "winhop.lnk").unlink(missing_ok=True)

    step("Registering the uninstaller")
    size_kb = int(TARGET.stat().st_size / 1024) if TARGET.is_file() else 0
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINST_KEY) as k:
        winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, f"winhop {APP_VERSION}")
        winreg.SetValueEx(k, "DisplayVersion", 0, winreg.REG_SZ, APP_VERSION)
        winreg.SetValueEx(k, "Publisher", 0, winreg.REG_SZ, PUBLISHER)
        winreg.SetValueEx(k, "DisplayIcon", 0, winreg.REG_SZ, str(TARGET))
        winreg.SetValueEx(k, "InstallLocation", 0, winreg.REG_SZ, str(INSTALL_DIR))
        winreg.SetValueEx(k, "UninstallString", 0, winreg.REG_SZ, f'"{UNINSTALLER}" /uninstall')
        winreg.SetValueEx(k, "QuietUninstallString", 0, winreg.REG_SZ, f'"{UNINSTALLER}" /uninstall /S')
        winreg.SetValueEx(k, "NoModify", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(k, "NoRepair", 0, winreg.REG_DWORD, 1)
        if size_kb:
            winreg.SetValueEx(k, "EstimatedSize", 0, winreg.REG_DWORD, size_kb)

    if not webview2_installed():
        step("Microsoft Edge WebView2 Runtime not found — installing it…")
        if install_webview2(step):
            step("Microsoft Edge WebView2 Runtime installed")

    step("Done")
    return steps


def uninstall(remove_data: bool) -> list[str]:
    steps: list[str] = []
    steps.append("Stopping winhop…")
    kill_app()
    for link in (START_MENU / "winhop.lnk", DESKTOP / "winhop.lnk"):
        try:
            link.unlink(missing_ok=True)
        except Exception:
            pass
    steps.append("Removing the registry entry")
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINST_KEY)
    except FileNotFoundError:
        pass
    if remove_data:
        steps.append("Removing %LOCALAPPDATA%\\winhop")
        shutil.rmtree(STATE_DIR, ignore_errors=True)
    steps.append("Removing the program files")
    # The uninstaller cannot delete itself while it runs: hand the folder to a detached shell.
    subprocess.Popen(
        ["cmd", "/c", "ping", "-n", "3", "127.0.0.1", ">nul", "&", "rmdir", "/s", "/q", str(INSTALL_DIR)],
        creationflags=CREATE_NO_WINDOW,
        close_fds=True,
    )
    return steps


# ---------------------------------------------------------------- silent mode
def silent_install() -> int:
    try:
        install(desktop_shortcut=True, start_menu=True)
        subprocess.Popen([str(TARGET)], close_fds=True)
        return 0
    except Exception as exc:
        print(f"install failed: {exc}", file=sys.stderr)
        return 1


def silent_uninstall() -> int:
    try:
        # Silent uninstall keeps %LOCALAPPDATA%\winhop (settings, logs, ranking) unless /data is passed.
        uninstall(remove_data="/data" in [a.lower() for a in sys.argv[1:]])
        return 0
    except Exception as exc:
        print(f"uninstall failed: {exc}", file=sys.stderr)
        return 1


# ---------------------------------------------------------------- GUI
def gui() -> int:
    import tkinter as tk
    from tkinter import ttk

    BG, PANEL, TEXT, MUTED, LINE = "#141518", "#1d1f23", "#ececec", "#9a9a9a", "#33353b"
    root = tk.Tk()
    root.title(f"winhop {APP_VERSION} setup")
    root.configure(bg=BG)
    root.geometry("560x460")
    root.resizable(False, False)
    try:
        root.iconbitmap(default=str(Path(getattr(sys, "_MEIPASS", ".")) / "winhop.ico"))
    except Exception:
        pass

    head = tk.Frame(root, bg=BG)
    head.pack(fill="x", padx=24, pady=(22, 0))
    tk.Label(head, text="winhop", bg=BG, fg=TEXT, font=("Segoe UI", 22, "bold")).pack(side="left")
    tk.Label(head, text=f"  {APP_VERSION}", bg=BG, fg=MUTED, font=("Consolas", 11)).pack(side="left", pady=(8, 0))
    tk.Label(root, text="Keeps OpenCode working on the free tier.", bg=BG, fg=MUTED,
             font=("Segoe UI", 10)).pack(anchor="w", padx=24, pady=(2, 16))

    box = tk.Frame(root, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
    box.pack(fill="x", padx=24)
    tk.Label(box, text="Install folder", bg=PANEL, fg=MUTED, font=("Segoe UI", 9)).pack(anchor="w", padx=14, pady=(12, 0))
    tk.Label(box, text=str(INSTALL_DIR), bg=PANEL, fg=TEXT, font=("Consolas", 9)).pack(anchor="w", padx=14, pady=(0, 12))

    desktop = tk.BooleanVar(value=True)
    startmenu = tk.BooleanVar(value=True)
    for var, text in ((startmenu, "Add to the Start Menu"), (desktop, "Create a desktop shortcut")):
        cb = tk.Checkbutton(root, text=text, variable=var, bg=BG, fg=TEXT, selectcolor=PANEL,
                            activebackground=BG, activeforeground=TEXT, font=("Segoe UI", 9), bd=0,
                            highlightthickness=0)
        cb.pack(anchor="w", padx=26, pady=(10, 0))

    status = tk.Label(root, text="No admin rights needed. Installs for this Windows user only.",
                      bg=BG, fg=MUTED, font=("Segoe UI", 9), anchor="w", justify="left")
    status.pack(fill="x", padx=24, pady=(14, 2))

    warp = shutil.which("warp-cli") or shutil.which("warp-cli.exe")
    warp_row = tk.Frame(root, bg=BG)
    warp_row.pack(fill="x", padx=24, pady=(0, 8))
    tk.Label(warp_row, text="Cloudflare WARP:", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(side="left")
    tk.Label(warp_row, text="found" if warp else "not installed",
             bg=BG, fg=TEXT if warp else "#d0d0d0", font=("Segoe UI", 9, "bold")).pack(side="left", padx=(6, 8))
    if not warp:
        link = tk.Label(warp_row, text="get it from 1.1.1.1", bg=BG, fg=MUTED, font=("Segoe UI", 9, "underline"),
                        cursor="hand2")
        link.pack(side="left")
        link.bind("<Button-1>", lambda _e: __import__("webbrowser").open("https://1.1.1.1/"))

    bar = ttk.Progressbar(root, mode="determinate", maximum=100)
    bar.pack(fill="x", padx=24, pady=(4, 12))

    row = tk.Frame(root, bg=BG)
    row.pack(fill="x", padx=24, pady=(0, 20))

    def set_status(text: str) -> None:
        status.configure(text=text)

    def finish_ok(warning: str = "") -> None:
        bar.configure(value=100)
        set_status(warning or "Installed. winhop is starting.")
        go.configure(text="Open winhop", state="normal", command=lambda: subprocess.Popen([str(TARGET)]))
        go.pack_forget()
        quit_btn = tk.Button(row, text="Close", command=root.destroy, bg=PANEL, fg=TEXT, bd=0,
                             font=("Segoe UI", 10, "bold"), padx=18, pady=8, activebackground=LINE,
                             activeforeground=TEXT)
        quit_btn.pack(side="right")
        open_btn = tk.Button(row, text="Open winhop", command=lambda: subprocess.Popen([str(TARGET)]),
                             bg=PANEL, fg=TEXT, bd=0, font=("Segoe UI", 10, "bold"), padx=18, pady=8,
                             activebackground=LINE, activeforeground=TEXT)
        open_btn.pack(side="right", padx=(0, 8))

    def worker() -> None:
        try:
            def on_step(msg: str) -> None:
                root.after(0, set_status, msg)

            steps = install(desktop_shortcut=desktop.get(), start_menu=startmenu.get(), on_step=on_step)
            warning = next((s for s in steps if s.startswith("WebView2 install failed")), "")
            root.after(0, bar.configure, {"value": 100})
            root.after(0, finish_ok, warning)
        except Exception as exc:
            root.after(0, set_status, f"Install failed: {exc}")

    def start() -> None:
        go.configure(state="disabled")
        set_status("Installing…")
        threading.Thread(target=worker, daemon=True).start()

    go = tk.Button(row, text="Install", command=start, bg="#f2f2f2", fg="#151619", bd=0,
                   font=("Segoe UI", 10, "bold"), padx=26, pady=8, activebackground="#ffffff")
    go.pack(side="right")

    root.mainloop()
    return 0


def gui_uninstall() -> int:
    import tkinter as tk
    from tkinter import messagebox

    root = tk.Tk()
    root.title(f"winhop {APP_VERSION} uninstall")
    root.configure(bg="#141518")
    root.geometry("480x250")
    root.resizable(False, False)

    tk.Label(root, text="Remove winhop?", bg="#141518", fg="#ececec", font=("Segoe UI", 16, "bold")).pack(
        anchor="w", padx=24, pady=(24, 4))
    tk.Label(root, text="The program files, shortcuts and the startup entry are removed.",
             bg="#141518", fg="#9a9a9a", font=("Segoe UI", 9), wraplength=420, justify="left").pack(anchor="w", padx=24)

    data = tk.BooleanVar(value=False)
    tk.Checkbutton(root, text="Also delete my settings, logs and ranking data",
                   variable=data, bg="#141518", fg="#ececec", selectcolor="#1d1f23",
                   activebackground="#141518", activeforeground="#ececec", font=("Segoe UI", 9),
                   bd=0, highlightthickness=0).pack(anchor="w", padx=26, pady=(14, 0))

    row = tk.Frame(root, bg="#141518")
    row.pack(fill="x", padx=24, pady=(18, 0))

    def do() -> None:
        try:
            uninstall(remove_data=data.get())
            messagebox.showinfo("winhop", "winhop has been removed.")
            root.destroy()
        except Exception as exc:
            messagebox.showerror("winhop", f"Uninstall failed: {exc}")

    tk.Button(row, text="Remove", command=do, bg="#f2f2f2", fg="#151619", bd=0,
              font=("Segoe UI", 10, "bold"), padx=22, pady=7).pack(side="right")
    tk.Button(row, text="Cancel", command=root.destroy, bg="#1d1f23", fg="#ececec", bd=0,
              font=("Segoe UI", 10), padx=18, pady=7).pack(side="right", padx=(0, 8))
    root.mainloop()
    return 0


def main() -> int:
    args = [a.lower() for a in sys.argv[1:]]
    if "/uninstall" in args or "--uninstall" in args:
        return silent_uninstall() if "/s" in args else gui_uninstall()
    if "/s" in args or "--silent" in args:
        return silent_install()
    return gui()


if __name__ == "__main__":
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
    sys.exit(main())
