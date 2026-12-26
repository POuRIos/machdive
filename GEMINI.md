# GEMINI.md — MachDive Project Memory & Critical Rules

This file is the permanent entry point for AI agents working in `POuRIos/machdive` (`v3.2.2` "Sentinel Velocity").
Read the context documents in `docs/context/` before making architectural, security, voice, privacy, or release changes:

- [docs/context/architecture.md](docs/context/architecture.md) — Two-crate workspace (`machdive-core` + `machdive-engine`), lazy/on-demand WGC capture, 8-core `DRI`/`RST` parallel JPEG, owner-only local IPC, `policy_epoch` privacy invalidation, idempotent strict-audit WAL protocol, 12-tool MCP schema, `/ws/live` v2, and OpenAI Realtime GA / Gemini Live bridges.
- [docs/context/rules-and-conventions.md](docs/context/rules-and-conventions.md) — Mandatory English-only & privacy rules, naming conventions, security invariants, CI/Immutable Release rules, and verification gates.
- [docs/context/debug-lessons.md](docs/context/debug-lessons.md) — Concrete bugs, P0/P1 audit findings, CI failures, and Windows build/IPC/TTS/WAL/multi-monitor lessons from `v2.1` through `v3.2.2`.

## Non-Negotiable Rules (Quick Checklist)
1. **100% English-Only Repo:** Zero Persian/Arabic characters in any tracked file, commit, PR, doc, or skill (`python scripts/verify_english_only.py` must pass with 0 violations).
2. **Zero Device/Personal Leakage:** Never commit host device names, hardware specs, personal usernames, or local profile paths. Use generic paths (`~/.machdive/...`).
3. **Mirror Skills Byte-Identically:** Keep `skills/machdive/`, `.agents/skills/machdive/`, and `.claude/skills/machdive/` identical (`tests/test_skill_integrity.py`).
4. **No Self-Approval / Out-of-Band Admin:** Never expose `allow_destructive` in MCP schemas. Never write `admin_token` into `~/.machdive/session.json`. Never approve truncated previews (`truncated: true` -> `422`).
5. **Observer Redaction & Metadata-Only Approvals:** Redact `type`/`write`/`paste` payloads from `ConversationStore` and `planned_steps`. Emit metadata-only `approval_request` in `/interact`, `/voice/tool-call`, and `/ws/voice`; keep untruncated `steps_preview` strictly in Admin-only `GET /approval/pending`.
6. **Fail-Closed Everywhere:** ACL errors, `OpenInputDesktop`/`GetUserObjectInformationW` failures, privacy enumeration errors / stale masks (`>250 ms`), broken symlinks (`symlink_metadata`), WAL I/O/parse errors, and unresolved WAL `INTENT`s MUST fail closed. Never rewrite ACLs on pre-existing parent directories.
7. **Voice & Provider Safety:** Describe voice as *"first experimental real-time voice layer, provider-agnostic by design"*. Use constant UTF-16LE `-EncodedCommand` + UTF-8 `stdin` for Windows SAPI TTS. Cap voice role at `Operator`. Default Cockpit to Push-to-Talk. Never expose permanent API keys to browser JS, URL `?key=`, logs, or CLI argv.
   - **OpenAI Realtime GA:** No `OpenAI-Beta` header; `session.type = "realtime"`; nested `audio.input`/`audio.output`; ephemeral client secrets.
   - **Gemini Live:** `x-goog-api-key` header (no `?key=`); `realtimeInput.audio`/`video` (no `mediaChunks`); ephemeral `auth_tokens`.
8. **CI-First Immutable Releases:** Never tag `vX.Y.Z` until ALL 5 `MachDive CI` jobs are green on `HEAD` of `main`. Never pass `--clobber` in `release.yml`. Release title format: `MachDive vX.Y.Z (<Codename>)` — e.g. `MachDive v3.2.2 (Sentinel Velocity)` (codename parsed from `CHANGELOG.md`).
9. **Local Gates Before Pushing:** `cargo fmt --all -- --check`, `verify_english_only.py`, `cargo clippy --workspace --all-targets -- -D warnings -W clippy::undocumented_unsafe_blocks`, `cargo test --workspace` (`60` Rust tests), `cargo build --release -p machdive-engine`, and all 8 Python unittest suites (`65` tests, including `test_provider_contracts.py` & `test_v322_audit_fixes.py`) against the release binary.
10. **Honest Claims:** Never claim 60 FPS capture = end-to-end 60 FPS. Clearly label Linux/macOS backends (`experimental`) and Python fallback (`experimental_restricted`). Distinguish Audit Tiers 1–4 honestly.
