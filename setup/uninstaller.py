"""Standalone winhop uninstaller (copied into the install folder by the setup)."""

from __future__ import annotations

import sys

import setup_winhop


def main() -> int:
    args = [a.lower() for a in sys.argv[1:]]
    if "/s" in args or "--silent" in args:
        return setup_winhop.silent_uninstall()
    return setup_winhop.gui_uninstall()


if __name__ == "__main__":
    sys.exit(main())
