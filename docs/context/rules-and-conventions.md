# MachDive Rules, Naming Conventions & Security Guardrails

> Mandatory rules for all future edits, PRs, releases, docs, and agent conversations on `POuRIos/machdive`.

---

## 1. Repository Hygiene & Language Rules
- **100% English-Only Repository:** Every tracked file, commit message, PR/release note, skill file, comment, and test MUST be strictly English. Zero Persian or Arabic characters.
  - Enforced by: `python scripts/verify_english_only.py` (must report `0` violations).
- **Zero Personal/Device Leakage:** NEVER put host device names, hardware specs, model numbers, personal usernames, or absolute local user paths (e.g., Windows profile directories, `DESKTOP-*`, `LAPTOP-*`) in READMEs, benchmarks, docs, tests, or source files. Use generic paths like `~/.machdive/...` or `<repo>/...`.
- **Single Source of Truth for Skills:** `skills/machdive/`, `.agents/skills/machdive/`, and `.claude/skills/machdive/` MUST remain **byte-identical**. Update `skills/machdive/` first, copy to both mirrors, and verify with `tests/test_skill_integrity.py`.
- **Keep `SKILL.md` Compact:** Frontmatter required (`name: machdive`, `description:`), total length under `350` lines.

---

## 2. Naming & Branding Conventions
- **Current Release Codename:** `"First Baseline"` for `v3.2.7` (Beta positioning; never use `"Approved"` or imply independent external audit). Historical `v3.2.2`–`v3.2.5` used `"Sentinel Velocity"`, `v3.2.0`–`v3.2.1` used `"Sentinel Live"`.
- **Mandatory Audit Honesty Line:** Every release note / `CHANGELOG.md` entry for `v3.2.7+` keeps `"Internal review only; no independent external audit."` and states remaining H1–H5 limits honestly (never claiming them "closed").
- **Unsigned Distribution Honesty:** Binaries are unsigned and verified via SHA-256 + GitHub SLSA build provenance attestation only.
- **Physical Approval Default:** Default policy is `PhysicalApprovalPolicy::DefaultSensitive` (never describe physical approval as `"opt-in --require-physical-approval"`).
- **GitHub Release Title Format:** `MachDive vX.Y.Z` (or `MachDive vX.Y.Z (<Codename>)` when a codename is specified in `CHANGELOG.md`). `.github/workflows/release.yml` derives the optional codename dynamically from `CHANGELOG.md` so titles never drift from docs.
- **Voice Feature Wording:** Always describe the voice layer honestly as:
  > **"first experimental real-time voice layer, provider-agnostic by design"**
- **Benchmark & Claim Honesty:**
  - Never present capture FPS (e.g., `60 FPS` WGC) as proof of end-to-end agent FPS.
  - Always distinguish capture latency, processing latency, encoding latency, and end-to-end latency.
  - Never claim sub-millisecond performance if measured latency is `1.7-2.7 ms`.
  - Never compare a cached read against a full screenshot CLI as an apples-to-apples speedup without stating the exact methodology.
  - Never claim Windows-native security/FPS parity for `platform/linux.rs`, `platform/macos.rs`, or `python/machdive/fallback_daemon.py` (label them `experimental` / `experimental_restricted`).
- **Audit Tier Honesty:** Clearly distinguish Tier 1 (in-memory ring), Tier 2 (best-effort JSONL), Tier 3 (durable write-ahead strict audit), and Tier 4 (tamper-evident/remote append-only — not implemented). Never describe ordinary JSONL as tamper-proof.

---

## 3. Security & Authorization Invariants (Never Weaken)
1. **No Agent Self-Approval:** `allow_destructive` must NEVER appear in MCP tool schemas (`mcp.rs`, `mcp_server.py`, or voice tool validation). `Operator` self-approval of destructive actions is always rejected with `403`.
2. **Out-of-Band Admin Isolation:** `admin_token` must NEVER be written to `~/.machdive/session.json`. Pass it via `MACHDIVE_ADMIN_TOKEN` or `--print-admin-token` (stderr only).
3. **Untruncated Human Approvals:** Never allow approving a truncated preview (`truncated: true` -> reject with `422`). Keep full untruncated `steps_preview` exclusively in Admin-only `GET /approval/pending` and Cockpit UI (`textContent`-safe, expandable `<details>`).
4. **Metadata-Only Approval Responses in Shared Channels:** `/interact`, `/voice/tool-call`, and `/ws/voice` broadcasts MUST only return approval metadata (`request_id`, `steps_hash`, `step_count`, `state`, `expires_in_secs`, `reason`), never raw `steps_preview` or `summary`.
5. **Observer Secret Redaction:** Raw `type`/`write`/`paste` payloads must never be stored unredacted in `ConversationStore` or broadcast to `Observer`.
6. **Voice Role Cap & Trigger Safety:**
   - Voice execution is capped at `Role::Operator`.
   - Default Cockpit voice input to **Push-to-Talk** (document cloud STT caveat for browser Web Speech API).
   - Never trigger emergency pause on bare single-word `"stop"`; require multi-word phrases (`"emergency stop"`, `"machdive stop"`).
   - Route voice `type`/`paste`/`press` intents through out-of-band human approval.
7. **Provider Credentials:** Permanent API keys (OpenAI, Gemini) must NEVER enter browser JS, URL query strings (`?key=`), logs, exceptions, session files, or CLI argv. Use backend-minted ephemeral tokens (`POST /voice/provider/ephemeral` with `curl --config -` over stdin) and headers (`Authorization: Bearer` / `x-goog-api-key`).
8. **Fail-Closed Everywhere:**
   - ACL failure on session or strict-audit files aborts the operation.
   - Do NOT rewrite ACLs on pre-existing parent directories; reject filesystem roots and OS system dirs.
   - `OpenInputDesktop` / `GetUserObjectInformationW` failure = locked/unknown -> block `/act` and `/reflex`.
   - Privacy enumeration failure or stale mask (`>250 ms`) -> zeroize & suppress frame.
   - Any unresolved WAL `INTENT` (recovered or runtime) or WAL read/parse error -> `degraded: true`, block sensitive ops until Admin `POST /audit/reconcile`.
   - Defensive actions (`pause`, `deny`, `revoke`, `stop`) remain available while degraded.
9. **Web/Transport Protections:** Reject `?token=` query auth (`401`). Use `Authorization` headers or single-use 30s WS tickets. Validate `Host` and `Origin` headers. Rate-limit buckets key on hashed `Authorization`, never spoofable client headers.
10. **Clip & Launch Paths:** Canonicalize full executable paths for `LaunchPolicy` (never basename-only). Use `symlink_metadata` in `validate_clip_path` to catch broken/dangling symlinks, and encode into a `create_new(true)` staging file.

---

## 4. Branch Protection, CI & Immutable Release Rules
- **`main` Branch Protection:** Required status checks must stay green (5 of 5 `MachDive CI` jobs):
  1. `security-audit` (`cargo audit`)
  2. `rust (ubuntu-latest)` (including macOS cross-check clippy)
  3. `python-and-integrity (ubuntu-latest)`
  4. `python-and-integrity (windows-latest)`
  5. `rust (windows-latest)` (format, clippy, Rust tests, release build, native Windows security/SDK/WS/MCP/voice/clip tests)
- **Strict Tagging Order:** NEVER create or push a release tag (`vX.Y.Z`) until ALL 5 `MachDive CI` jobs pass `success` on the exact `HEAD` commit of `main`.
- **Immutable Releases:** Keep GitHub Immutable Releases **enabled** on `POuRIos/machdive`. Never pass `--clobber` in `.github/workflows/release.yml` — a re-run against an existing tag must fail. Publish new fixes under a new version tag.
- **Required Release Artifacts (4):**
  - `machdive-vX.Y.Z-windows-x86_64.exe`
  - `machdive-skill-vX.Y.Z.zip`
  - `SHA256SUMS.txt`
  - `PROVENANCE.json`
  (Plus SLSA build provenance attestation via `actions/attest-build-provenance@v2`.)
- **Keep Release Assets & Docs Synced:** Bump version consistently across `Cargo.toml`, `Cargo.lock`, `pyproject.toml`, `.claude-plugin/plugin.json`, `python/machdive/__init__.py`, `python/machdive/mcp_server.py`, `scripts/build_release.ps1`, `scripts/generate_assets.py`, `README.md`, `CHANGELOG.md`, `SECURITY.md`, `docs/`, `skills/machdive/SKILL.md` (+ mirrors), and version assertions in `tests/test_python_sdk.py`.

---

## 5. Required Local Verification Gates Before Pushing
1. `cargo fmt --all -- --check`
2. `python scripts/verify_english_only.py`
3. `cargo clippy --workspace --all-targets -- -D warnings -W clippy::undocumented_unsafe_blocks`
4. `cargo test --workspace`
5. `cargo build --release -p machdive-engine`
6. Run ALL Python test suites with `MACHDIVE_BIN` pointing to the built release binary (8 suites, 65 tests):
   `python -m unittest tests/test_skill_integrity.py tests/test_fallback_parity.py tests/test_voice_runtime.py tests/test_voice_providers.py tests/test_provider_contracts.py tests/test_v322_audit_fixes.py tests/test_security_and_reliability.py tests/test_python_sdk.py -v`
7. Diff hygiene check (no personal paths, device names, or non-English chars).

---

## 6. Windows PowerShell & Toolchain Conventions
- **PowerShell 5.1:** Use `;` and check `$LASTEXITCODE` (never `&&` or `||`). Use `python` (not `python3`).
- **Response Language:** Reply to the user in concise Persian with clickable `file:///` links (forward slashes) and live GitHub URLs. Keep all repo contents strictly English.
- **Local Binary Replacement:** Never overwrite `~/.machdive/bin/machdive.exe` without user confirmation. When replacing, stop any running `machdive.exe` first, swap atomically via temp file + `.bak`, sync the Antigravity plugin (`plugin.json`, `rules/AGENTS.md`, `skills/machdive/SKILL.md`), verify with `doctor` + stdio MCP probe, then clean `target/`, `%TEMP%\machdive-link-shim`, `.bak`, `.pytest_cache`, and `__pycache__`.
