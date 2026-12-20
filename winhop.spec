# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for winhop (rebranded from openhop 3.7.1).

Layout mirrors the original bundle: the app code is frozen into the PYZ
and its own sources are shipped as data under ``src/`` so the app can
deploy the worker scripts to %LOCALAPPDATA%\\winhop\\scripts.
"""
import glob
import os

SRC = "src"

datas = [(f"{SRC}/ui", "ui"), (f"{SRC}/assets", "assets")]
datas += [(p, "src") for p in glob.glob(f"{SRC}/*.py")]
datas += [(p, "src/ui") for p in glob.glob(f"{SRC}/ui/*")]
datas += [(p, "src/assets") for p in glob.glob(f"{SRC}/assets/*")]

hiddenimports = [
    "webview.platforms.winforms",
    "webview.platforms.edgechromium",
    "clr_loader",
    "pythonnet",
    "pystray._win32",
    "PIL.Image",
    "PIL.ImageDraw",
    "win32com.client",
    "win32com.shell",
    "pythoncom",
    "pywintypes",
]

a = Analysis(
    [f"{SRC}/winhop_app.py"],
    pathex=[os.path.abspath(SRC)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "unittest", "pydoc_data"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="winhop",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=os.path.join(SRC, "assets", "winhop.ico"),
    version="version_info.txt",
)
