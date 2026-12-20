# -*- mode: python ; coding: utf-8 -*-
"""Small standalone uninstaller that the setup drops into the install folder."""
import os

ROOT = os.path.dirname(SPECPATH)

a = Analysis(
    ["uninstaller.py"],
    pathex=[SPECPATH],
    binaries=[],
    datas=[(os.path.join(ROOT, "src", "assets", "winhop.ico"), ".")],
    hiddenimports=["setup_winhop"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["numpy", "webview", "clr_loader", "pythonnet", "psutil", "PIL", "pystray"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="winhop-uninstall",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    icon=os.path.join(ROOT, "src", "assets", "winhop.ico"),
)
