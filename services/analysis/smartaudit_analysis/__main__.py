"""Entry point of the analysis service (and of the desktop sidecar binary built with PyInstaller)."""

from .api import main

if __name__ == "__main__":
    main()
