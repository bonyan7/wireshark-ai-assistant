#!/usr/bin/env python3
"""Launcher used by the Wireshark plugin and setup.ps1.

The plugin runs this file with pythonw.exe (no console window).  Keeping a
launcher script at the project root means imports work regardless of the
process working directory.
"""

from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from bridge.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
