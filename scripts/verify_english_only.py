"""Verifies that all text files in the MachDive repository are 100% English (zero Persian/Arabic characters)."""

from __future__ import annotations

import re
import sys
from pathlib import Path

PERSIAN_ARABIC_RE = re.compile(r"[\u0600-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF]")
SKIP_DIRS = {".git", "target", "__pycache__", ".machdive", "dist", "build", ".venv"}
TEXT_EXTS = {
    ".rs", ".py", ".md", ".toml", ".json", ".yml", ".yaml",
    ".ps1", ".sh", ".html", ".css", ".js", ".txt", "",
}


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    hits = []
    scanned = 0

    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() not in TEXT_EXTS and path.name != "LICENSE":
            continue
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if PERSIAN_ARABIC_RE.search(line):
                hits.append(f"{path.relative_to(root)}:{lineno}: {line.strip()[:120]}")

    if hits:
        print(f"FAIL: Found {len(hits)} non-English Persian/Arabic line(s):", file=sys.stderr)
        for h in hits[:20]:
            print(f"  {h}", file=sys.stderr)
        return 1

    print(f"PASS: 0 non-English Persian/Arabic characters found across {scanned} files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
