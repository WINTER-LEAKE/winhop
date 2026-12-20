# -*- mode: python ; coding: utf-8 -*-
"""Installer for winhop: bundles the built app + the standalone uninstaller."""
import os

ROOT = os.path.dirname(SPECPATH)

a = Analysis(
    ["setup_winhop.py"],
    pathex=[SPECPATH],
    binaries=[],
    datas=[
        (os.path.join(ROOT, "dist", "winhop.exe"), "."),
        (os.path.join(ROOT, "dist", "winhop-uninstall.exe"), "."),
        (os.path.join(ROOT, "src", "assets", "winhop.ico"), "."),
    ],
    hiddenimports=[],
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
    name="winhop-1.0.0-setup",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    icon=os.path.join(ROOT, "src", "assets", "winhop.ico"),
    version=os.path.join(ROOT, "version_info.txt"),
)
