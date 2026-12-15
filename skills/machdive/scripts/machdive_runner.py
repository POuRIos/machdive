"""Portable cross-agent runner for the MachDive skill."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PY_SRC = ROOT / "python"
if str(PY_SRC) not in sys.path:
    sys.path.insert(0, str(PY_SRC))

from machdive.cli import main  # noqa: E402

if __name__ == "__main__":
    main()
