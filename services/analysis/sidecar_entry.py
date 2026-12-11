"""PyInstaller entry point for the desktop sidecar (see .github/workflows/release.yml)."""

import os
import sys

if getattr(sys, "frozen", False):  # bundled: config files sit next to the code
    os.environ.setdefault("SMARTAUDIT_CONFIG_DIR", os.path.join(sys._MEIPASS, "config"))  # type: ignore[attr-defined]
os.environ.setdefault("SMARTAUDIT_MODE", "desktop")

from smartaudit_analysis.api import main  # noqa: E402

main()
