#!/usr/bin/env python3
"""Repository entry point for the Broccoli Security Auditor GUI."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
CORE_DIR = ROOT / "Core"

if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))

from broccoli_gui import main

if __name__ == "__main__":
    main()
