# MachDive Debugging, Audit & Release Lessons Learned

> Concrete bugs, security vulnerabilities, CI failures, and platform gotchas discovered and resolved from `v2.1` through `v3.2.2`. Check this file before modifying security, privacy, voice, WAL, ACL, IPC, or release code.

---

## 1. Windows Security, ACL & Desktop Lock Lessons

### 1.1 Ignoring ACL Errors Makes Session Protection Fail-Open
- **Bug (`v3.0`):** `let _ = restrict_owner_only(dir, true);` and `let _ = restrict_owner_only(&s_path, false);` silently ignored failures and could return `Ok` on unprotected `session.json`.
- **Fix:** Apply and verify owner-only ACLs **before** writing secrets to the temp file, replace atomically (`MoveFileExW` without deleting the prior file first), and re-verify the final file ACL. Fail closed on any error.

### 1.2 Explicit `OWNER RIGHTS` (`S-1-3-4`) ACE & Parent-Directory ACL Overwrites
- **Bug (`v3.2.0`):**
  1. `restrict_owner_only` needed to strip explicit `OWNER RIGHTS` (`S-1-3-4`) ACEs so ACL verification matched expected owner-only state across Windows runners.
  2. `ensure_secure_sink_path` ran `icacls /inheritance:r` on the **parent directory** of `--audit-log` (stripping `SYSTEM`/`Administrators` — dangerous for `--audit-log C:\audit.jsonl`, Defender, backup, and Search Indexer).
- **Fix (`v3.2.1`):** Never rewrite ACLs on pre-existing parent directories. Reject filesystem roots and OS system dirs via `is_forbidden_root_or_system_dir()`. In `verify_parent_dir_acl()`, allow `SYSTEM`, `Administrators`, and `OWNER RIGHTS` on pre-existing parent dirs while rejecting broad principals (`Everyone`, `Users`, `Authenticated Users`).
- **Performance Gotcha:** Calling `icacls.exe` subprocess on every single audit write blocks async handlers. Cache `current_windows_identity()` via `OnceLock` and verify once at open/policy boundaries rather than spawning `icacls` per record.

### 1.3 `GetUserObjectInformationW` Error Treated as Unlocked Desktop
- **Bug (`v3.0`):** `if ok.is_err() { return false; }` treated unknown desktop state as unlocked (fail-open).
- **Fix:** Any failure of `OpenInputDesktop`, `GetUserObjectInformationW`, empty desktop name, or unrecognized desktop name returns `locked`/`unknown` and blocks `/act` and `/reflex`.

### 1.4 Physical vs Synthetic `ESC` & `SendInput` Return Value
- **Bug (`v2.1`):** `SendInput` used `dwExtraInfo: 0` and ESC detection used `GetAsyncKeyState & 0x8001` (unreliable across processes). Agent's own synthetic `ESC` could false-trigger emergency stop, and short `SendInput` writes on elevated/UIPI windows went unnoticed.
- **Fix:** Tag `SendInput` with `MACHDIVE_INPUT_MAGIC = 0x4D445633`, check the returned event count, and monitor physical input via `WH_KEYBOARD_LL`/`WH_MOUSE_LL` ignoring `LLKHF_INJECTED`/`LLMHF_INJECTED` and magic-tagged events.

### 1.5 Broken Symlinks Bypassed `cur.exists()` in Clip Path Validation
- **Bug (`v3.0`):** `if cur.exists() && is_reparse_or_symlink(cur)` skipped dangling symlinks because `exists()` returns `false` when the target is missing (yet FFmpeg could create the file at the external target directory).
- **Fix:** Use `std::fs::symlink_metadata` and encode to a unique `create_new(true)` staging file before finalizing.

---

## 2. Privacy Redaction & Multi-Monitor Lessons

### 2.1 Multi-Monitor Coordinate Origin Mismatch (P1 Leak)
- **Bug (`v3.0`):** `GetWindowRect` returns virtual-desktop coordinates (e.g., `x = 2000` on a right secondary monitor, negative on left/top monitors), while `CreateForMonitor` capture starts at `(0, 0)` locally. Applying unshifted rects clipped masks completely off-screen.
- **Fix:** Carry `(origin_x, origin_y)` on every frame (`WgcState`, `DxgiState`, `GdiState`), refresh live via `GetMonitorInfoW` on every acquire, translate window/cursor/UIA rects via `Rect::to_frame_local` (`i64` math), and test all four monitor quadrants + border-straddling windows + mixed DPI + dynamic layout shifts.

### 2.2 Stale Pre-Policy Frames Remaining in Ring Buffer / Caches
- **Bug (`v3.2.0`):** Adding a blocklist entry updated `SafetyGuard` without atomically invalidating already-captured frames in the ring buffer, caches, WS stream, MJPEG stream, or clip buffer.
- **Fix (`v3.2.1`):** Stamp every `FrameSlot` and cached image with a monotonic `policy_epoch`. Run all policy changes and monitor topology shifts through `transition_privacy_policy()` (pause publish -> zeroize/purge ring & caches -> bump `policy_epoch` -> refresh masks synchronously -> resume). Check `policy_epoch` on `/observe`, `/ws/live`, `/stream/mjpeg`, `/clip`, and `machdive_clip`.

### 2.3 Privacy Timing Flake in Tests
- **Lesson (`v3.1.0` CI):** Checking pixels immediately after updating the blocklist can observe a frame already in flight before redaction finishes. Wait for the updated frame/epoch before asserting pixel zeroing.

---

## 3. Strict Audit WAL Lessons

### 3.1 Recovered Unresolved Transactions Ignored After Restart
- **Bug (`v3.2.0`):**
  - `new_strict()` reconstructed unresolved transactions but reset `runtime_unresolved_count` to `0`.
  - `sink_status().degraded` and `begin_transaction()` ignored recovered unresolved `INTENT`s.
  - `recover_unresolved_transactions()` could return empty on read failure.
  - Malformed/truncated WAL lines were silently skipped.
  - Transaction IDs restarted at `1` after restart (breaking `since_id` consumers).
  - No administrative reconcile/ack existed for orphaned `INTENT`s.
- **Fix (`v3.2.1`):** Full WAL reconstruction on startup (`Err` on I/O failure, `integrity_degraded: true` on corrupt/truncated records), single `is_degraded_locked()` predicate across status + gates, restored monotonic `next_id`/`next_tx_seq`, Admin-only `POST /audit/reconcile` (`AuditTxPhase::Reconciled`).

### 3.2 TOCTOU & Missing Strict-Audit Coverage
- **Lesson:** Checking `sink_status()` before an independent mutation is NOT a write-ahead guarantee. Serialize sensitive operations around `INTENT -> flush+sync_data -> mutate -> COMMITTED|FAILED -> flush+sync_data`. Ensure HTTP, MCP (`machdive_safety.add_blocklist`, etc.), and voice tool routes all flow through the exact same `execute_safety_action()` WAL path.

---

## 4. Voice, TTS & Provider Bridge Lessons

### 4.1 PowerShell Smart-Quote Command Injection in Python SAPI TTS
- **Bug (`v3.2.0`):** `python/machdive/voice.py` escaped only ASCII `'` (`replace("'", "''")`) and interpolated untrusted text (including webpage-controlled window titles!) inside single-quoted PowerShell commands. PowerShell also treats Unicode smart quotes (`‘ ’ ‚ ‛`) as string delimiters, enabling arbitrary command execution.
- **Fix (`v3.2.1`):** Run a **constant UTF-16LE `-EncodedCommand`** script that reads untrusted text strictly from UTF-8 `stdin`. Zero string interpolation.

### 4.2 Raw `type`/`paste` Secrets Leaking Through `InteractResponse` & `/ws/voice`
- **Bug (`v3.2.0` -> caught in `v3.2.1` review):**
  1. `ConversationStore` stored raw `type <secret>` text visible to `Observer` on `GET /conversation` and `/ws/voice`.
  2. Even after redacting `ConversationStore` and `planned_steps`, `interact_internal` and `execute_voice_tool_call` still embedded the full `PendingApprovalView` (containing unredacted `steps_preview` & `summary`) into `InteractResponse.approval_request`, which was broadcast over `/ws/voice`!
- **Fix (`v3.2.1`):** Redact `type`/`write`/`paste` in `ConversationStore` and `planned_steps`, AND emit **metadata-only** `approval_request` JSON (`request_id`, `steps_hash`, `step_count`, `state`, `expires_in_secs`, `reason`) in `interact_internal` and `execute_voice_tool_call`. Keep full untruncated `steps_preview` exclusively in Admin-only `GET /approval/pending`.

### 4.3 UTF-8 & Punctuation Byte-Slicing Panic in `parse_utterance`
- **Bug (`v3.2.0`):** Slicing `trimmed` using a byte offset computed from normalized lowercase `norm` (with punctuation stripped) turned `"focus Notepad."` into `"otepad"` and risked panicking on non-ASCII char boundaries.
- **Fix (`v3.2.1`):** Use `strip_ascii_prefix_ci` safely on `trimmed` itself and cover with table-driven tests (punctuation, uppercase, Unicode).

### 4.4 Outdated Provider Protocols & Credential Leaks
- **OpenAI Realtime:** Old `OpenAI-Beta: realtime=v1` header and flat schema are deprecated. Use GA endpoint (no beta header), `session.type = "realtime"`, nested `audio.input`/`audio.output` (PCM16 24 kHz), `response.output_audio.delta`, `response.function_call_arguments.done`, `conversation.item.create` + `response.create`, and `POST /v1/realtime/client_secrets` for browser WebRTC.
- **Gemini Live:** Never pass `?key=` in WebSocket URL query strings; never use deprecated `mediaChunks`. Use `x-goog-api-key` header, `models/gemini-2.5-flash-native-audio-preview-12-2025`, `realtimeInput.audio`/`video`, `serverContent.interrupted`, and `POST /v1alpha/auth_tokens` for browser WS.
- **Daemon Ephemeral Minting:** Pass Authorization/API key headers via `curl --config -` over `stdin` so permanent secrets never appear in process `argv`.

### 4.5 Mock WebSocket Race in `test_openai_realtime_ga_bridge_mock_ws`
- **Bug:** Mock server closed WS right after receiving `function_call_output` + `input_audio_buffer.append`, before reading the immediately following `response.create`.
- **Fix:** Wait for `got_tool_out and got_audio_in and got_response_create` before closing the mock WS.

---

## 5. Local Windows Build, CI & Release Lessons

### 5.1 Windows GNU-LLVM Linker Shim (Local Machine Only)
When building locally with `x86_64-pc-windows-gnullvm`, Cargo may fail finding `libunwind.a` / `crt2.o` unless configured:
```powershell
$sysroot = rustc --print sysroot
$gnuSelf = "$sysroot\lib\rustlib\x86_64-pc-windows-gnu\lib\self-contained"
$lld = "$sysroot\lib\rustlib\x86_64-pc-windows-gnu\bin\rust-lld.exe"
$shimDir = "$env:TEMP\machdive-link-shim"
New-Item -ItemType Directory -Force -Path $shimDir | Out-Null
Copy-Item "$gnuSelf\libgcc_eh.a" "$shimDir\libunwind.a" -Force
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER = $lld
$sep = [char]0x1f
$env:CARGO_ENCODED_RUSTFLAGS = (@("-L", "native=$gnuSelf", "-L", "native=$shimDir", "-C", "link-arg=$gnuSelf\crt2.o") -join $sep)
```
Clean `$env:TEMP\machdive-link-shim` after builds during cache cleanup.

### 5.2 Release Title Drift & Tag Timing
- **Bug (`v3.2.0`):** Release workflow hardcoded `"Sentinel Hardened"` while README/CHANGELOG said `"Sentinel Live"`. Fixed in `eb03fff` by parsing the codename directly from `CHANGELOG.md`.
- **Bug (`v3.0` / `v3.2.0`):** Earlier tags were pushed before CI went green on `HEAD`, forcing follow-up fix commits after release tags. With **Immutable Releases** enabled, **always verify 5/5 green `MachDive CI` on `main` BEFORE tagging `vX.Y.Z`**.

### 5.3 Windows Test Suite Gaps & File Locking
- Earlier CI skipped `tests/test_security_and_reliability.py` and `tests/test_python_sdk.py` on Windows runners — now both are mandatory gates in `ci.yml` (`rust (windows-latest)`) and `release.yml`.
- Replace locked `~/.machdive/bin/machdive.exe` by stopping the running `machdive.exe` process first, copying to `.new`, moving old to `.bak`, moving `.new` into place, verifying `doctor` + stdio MCP probe, and deleting `.bak`.

### 5.4 Disk Space Hygiene
- Release + debug builds inside `target/` quickly grow to `~1.6 GB`. After installing a verified release binary and passing CI, delete `target/`, `%TEMP%\machdive-link-shim`, `.bak`, `.pytest_cache`, and `__pycache__`.

---

## 6. Trust-Layer Lessons (`v3.2.6`)

### 6.1 Windows Drops `0 px` Relative Mouse Moves and `0`-Delta Wheel Events Before `WH_MOUSE_LL`
- **Bug (`v3.2.6` M1 live smoke check):** `run_active_hook_probe` initially sent `MOUSEEVENTF_MOVE` with `dx=0, dy=0`, which produced `kb_ok=true mouse_ok=false` in the live audit log. Empirically, `MOUSEEVENTF_WHEEL` with `mouseData=0` is also dropped.
- **Fix:** Query `GetCursorPos` + virtual desktop metrics (`SM_XVIRTUALSCREEN`/`SM_YVIRTUALSCREEN`/`SM_CXVIRTUALSCREEN`/`SM_CYVIRTUALSCREEN`), send `MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` to the exact current cursor coordinates with `dwExtraInfo = tag`, and swallow the uniquely tagged probe inside `mouse_hook_proc` / `kb_hook_proc` by returning `LRESULT(1)`.

### 6.2 Durable Idempotency Tombstones Across Test Runs
- **Lesson (`v3.2.6` H3):** Because `idempotency-<port>.jsonl` persists durably on disk even in non-strict mode, repeated test runs using hardcoded `idempotency_key` strings correctly return `409 Conflict`. Always generate fresh `uuid4` / random hex keys per test invocation.

---

## 6. v3.2.2 IPC, Performance & Windows Build Lessons

### 6.1 `handle_stop` Shutdown Deadlock with Local IPC (`notify_one` vs `notify_waiters`)
- **Bug (`v3.2.2`):** After adding `ipc.rs`, `test_18_strict_audit_fail_closed_on_degraded_sink` hung waiting for `POST /stop` to terminate the daemon. `handle_stop` called `state.shutdown_notify.notify_one()`, which woke only the IPC accept task (first in FIFO waiter queue) and consumed the permit, leaving `axum::serve`'s `shutdown_wait` parked indefinitely.
- **Fix:** Switch `handle_stop` to `state.shutdown.store(true, Ordering::Release); state.shutdown_notify.notify_waiters();` (and re-notify inside `shutdown_wait`).

### 6.2 `LocalFreeGuard(HLOCAL)` Is Not `Send` Across `.await`
- **Bug (`v3.2.2`):** Holding a raw Win32 `HLOCAL` pointer inside an RAII guard across async boundaries failed Rust `Send` bounds in `ipc.rs`.
- **Fix:** Store the descriptor pointer as `usize` inside `LocalFreeGuard(usize)` and reconstruct `HLOCAL` only inside `Drop` to call `LocalFree`.

### 6.3 Static-Screen Cache-Miss Bug in `observe_internal`
- **Bug (`v3.2.2`):** Cold/static screens repeatedly missed the pre-encoded frame cache inside `observe_internal`, inflating latency on repeated observations.
- **Fix:** Check matching `policy_epoch`, sequence, and quality before triggering a fresh encode.

### 6.4 16 GB RAM Build & Benchmark Memory Ordering
- **Issue (`v3.2.2`):** Parallel `cargo build -j 8` triggered Windows virtual-commit exhaustion (`os error 1455`). Running `_bench_native_capture()` *while* the 512 MB ring-buffer daemon was active triggered an `8,294,400`-byte allocation failure.
- **Fix:** Build locally with `-j 1` (and close heavy background apps if virtual commit is tight). In `benchmarks/bench_v322_gate.py`, always run `_bench_native_capture()` *before* `_start_daemon()`.

### 6.5 Test Suite Totals (`v3.2.2`)
- Rust: `machdive-core` (`50/50`) + `machdive-engine` (`10/10`) = **`60/60`**.
- Python (8 suites against release binary): **`65/65`**, including `test_provider_contracts.py` and `test_v322_audit_fixes.py`.

### 6.6 PowerShell `Get-Content -Raw | Select-String '^##...'` Multiline Anchor Bug
- **Bug (`v3.2.2`):** In `.github/workflows/release.yml`, `Get-Content "CHANGELOG.md" -Raw | Select-String -Pattern "^##\s+..."` matched `^` only at byte 0 of the file (missing `v3.2.2` on line 3), silently falling back to the default codename.
- **Fix:** Iterate line-by-line with `Get-Content "CHANGELOG.md"` (and extract the full section into `--notes-file` for `gh release create`).

---

## 7. v3.2.4 Ruthless Audit Hardening Lessons (`A-01`–`A-14`)

- **Non-Reentrant Mutex Deadlock in Audio Sinks (`A-02`):** `WinMMWaveOutSink.write()` and `SubprocessAudioOutSink.write()` acquired `self._lock` and called `self.open()`, which tried to acquire `self._lock` again — instant deadlock whenever `write()` ran before `open()` or after `reset()`. Always split `open()` into `open()` + `_open_locked()`.
- **UIA Desktop Root Leak (`A-01`):** Falling back to `auto.GetRootElement()` in `list_elements()` when `app_filter` missed or foreground HWND was invalid risks leaking UIA text from unrelated sensitive windows. Fail closed returning `[]`.
- **Canceled-Future In-Flight Leaks (`A-06`):** Always wrap `idempotency.try_begin()` in an RAII drop guard (`TxCompletionGuard` / `VoiceTxGuard`) calling `abort_if_non_terminal()` and waking waiters on drop.
- **Overlapped Win32 Named Pipe Timeouts (`A-08`):** Synchronous `ReadFile`/`WriteFile` on Windows Named Pipes can hang indefinitely on a stalled server; use `FILE_FLAG_OVERLAPPED`, a persistent manual-reset event, `WaitForSingleObject`, and `CancelIoEx`.
- **Parallel JPEG Panic-Safety (`A-03`):** Always wrap worker closures in `catch_unwind` with an RAII `RemainingGuard` so a panic never deadlocks the caller on the condvar.

---

## 8. v3.2.7 ("First Baseline") Trust-Gap & Release Lessons

- **Non-Strict Idempotency Reconcile Validation Mismatch (`H3`):** Live end-to-end testing caught `handle_audit_reconcile` checking `committed|rolled_back|aborted|not_executed` on its fallback branch while `reconcile_transaction` validated `confirmed_committed|confirmed_aborted|unknown_acknowledged` first — leaving no valid string to reconcile a non-strict `outcome_unknown` marker over HTTP. Always align fallback outcome validators with the primary validator.
- **Mutex Held Across `sync_data()` (`Item 12`):** Holding the `IdempotencyStore` mutex across durable `sync_data()` inflated `H_real_agent_cycle_ms` under concurrent workers. Using a persistent `BufWriter<File>` + `Arc<IdempotencyWriter>` background writer and dropping the mutex before `append_sync` recovered closed-loop cycle latency from `3.444 ms` to `~1.19 ms` (`2.90x`).
- **Win32 Atomic Owner-Only Key Creation (`Item 9`):** `CreateFileW` with `CREATE_NEW` and protected SDDL `D:P(A;;FA;;;{sid})` must pass `FILE_SHARE_READ` (not `FILE_SHARE_NONE`) so same-owner `GetNamedSecurityInfoW` can verify the 0-byte file ACL while open before writing seed bytes.
- **Full Window Identity Pinning (`Item 11b`):** Pin `PinnedInputTarget { hwnd, pid, start_time }` (not just HWND or process name) across keyboard steps and wrap `Type`/`Paste`/`Press`/`KeyDown`/`KeyUp` in `PinnedKbGuard` so `WH_KEYBOARD_LL` swallows marked `MACHDIVE_INPUT_MAGIC` events on focus drift.
- **Linux `0755` Parent Dir Trap in Strict-Audit Tests (`Item 10`):** Calling `write_seed_file_secure` inside a temp dir creates that dir under default Linux umask `0755`, causing `AuditLog::new_strict_with_config` to fail closed. Place strict WAL test files in a dedicated fresh subdirectory (e.g., `dir.join("wal").join("audit.jsonl")`) so `ensure_secure_sink_path` creates it with mode `0700`.
- **PowerShell 5.1 Binary Pipeline Mangling:** `git archive v3.2.6 | tar -x` corrupts binary tar streams in Windows PowerShell 5.1. Always use `git archive --format=zip -o <path> <tag>` followed by `Expand-Archive`.
- **Variance-Derived 3-Run Perf Gate (`Item 7.2`):** Single-run benchmarks miss host jitter; `v3.2.7+` requires `>= 3` independent paired runs (`3 x 200s = 600s` aggregate per side) and `median(v3.2.6) + max(3 * stdev, 0.20 * median, 0.25 ms)` plus a `1.60 ms` p50 / `25.0 ms` p99 ceiling on `H_real_agent_cycle_ms`.
