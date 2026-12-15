# Contributing to MachDive

Thank you for your interest in contributing to **MachDive**!

## Development Setup
1. **Rust:** Install stable Rust (`cargo test --workspace`, `cargo build --release`).
2. **Python:** Python 3.10+ (`python -m unittest discover tests -v`).
3. **FFmpeg:** Required for `machdive clip` H.264 MP4 micro-clip export tests.

## Pull Request Checklist
- Keep all code, documentation, and commit messages in **English** (`python scripts/verify_english_only.py` must pass).
- If you edit `skills/machdive/`, mirror changes into `.agents/skills/machdive/` and `.claude/skills/machdive/`.
- Run `cargo test --workspace` and `python -m unittest discover tests -v` before opening a PR.
- Use Conventional Commit subjects (`feat:`, `fix:`, `docs:`, `perf:`, `chore:`).
