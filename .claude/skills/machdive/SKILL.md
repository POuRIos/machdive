---
name: machdive
description: >
  Operate any desktop application at sub-millisecond speed using MachDive's live 60 FPS GPU video
  ring buffer (DXGI/GDI), Foveal Delta Vision, ReflexBus atomic action batches, MachHUD overlay,
  and human-first safety guardrails. Use whenever an AI agent needs to see, watch, or control the
  desktop: click, drag, scroll, type or paste text, press hotkeys, inspect live UI motion, wait
  for animations to settle, export live H.264 MP4 clips, read accessibility trees, or manage
  windows across Windows, macOS, and Linux. Triggers on: "control mouse", "control keyboard",
  "desktop automation", "computer use", "click button", "fill form", "watch screen", "live video",
  "foveal observe", "machdive", "operate app", "record screen clip", or any GUI interaction task.
---

# MachDive — Live-Video Desktop Vision & Reflex Control

MachDive replaces slow turn-by-turn screenshot loops with a **persistent 60 FPS GPU video ring buffer (`FoveaStream`)**, **16x16 sub-millisecond tile motion detection**, **Foveal Delta Vision** (compact peripheral overview + 1:1 native-resolution crop of changed pixels), and **atomic `ReflexBus` action batches** with zero cold-start overhead.

## Core Mental Model: The 3-Step Live Reflex Loop

Never poll full screenshots after every tiny click. Follow this 3-step loop:

1. **Observe (`machdive_observe` / `observe --mode foveal`)**
   - Default to `mode="foveal"` (`85%–97%` fewer vision tokens than full 1080p PNGs while keeping 1:1 native-resolution clarity on the active/changed region).
   - Use `mode="filmstrip"` when you need to perceive motion over the last 1.5 seconds (4–6 temporal keyframes stitched into one image).
   - Set `include_elements=true` when you want native accessibility (UIA) bounding boxes and Set-of-Mark `[1]`, `[2]` badges fused onto the live frame.

2. **Act (`machdive_act` / `act --json`)**
   - Group related window, mouse, keyboard, clipboard `paste`, and `wait_settle` steps into a single `ReflexBus` batch (up to 64 steps per call, zero process-spawn latency).
   - Prefer `{"op": "paste", "text": "..."}` over character-by-character `type` for long, multiline, or Unicode text (automatically restores the previous clipboard).
   - Use `{"op": "wait_settle", "quiet_ms": 90}` or `{"op": "wait_motion"}` inside the batch instead of blind `sleep` calls — MachDive watches the live GPU stream and wakes up the millisecond UI animations finish.

3. **Verify (`settle_after=true` + `return_observation=true` or `machdive_clip`)**
   - `machdive_act` automatically waits for the screen to settle and returns a fresh foveal observation in the same round-trip.
   - Set `verify_change=true` on critical clicks to abort immediately if the action produced zero visual delta.
   - Use `machdive_clip` (`seconds=2.0`) when a multimodal video model needs an H.264 MP4 micro-clip of what just happened.

## Tooling Modes (MCP First, Portable Runner Fallback)

### Mode A: MCP Tools (Claude Code, Cursor, Antigravity, Codex, Windsurf, Cline)
- `machdive_status` — Check daemon health, capture backend, FPS, ring depth, and safety state.
- `machdive_observe` — Instant frame from RAM ring buffer (`foveal` | `filmstrip` | `full` | `annotated` | `telemetry_only`).
- `machdive_watch` — Async wait on live stream (`settle` | `motion` | `region_change`).
- `machdive_act` — Execute a multi-step `ReflexBus` batch with human-takeover preemption.
- `machdive_clip` — Encode an H.264 MP4 micro-clip from RAM ring buffer.
- `machdive_windows` — List displays, windows, and optional UIA elements.
- `machdive_hud` — Toggle or draw live target bounding boxes on the click-through `MachHUD` overlay.
- `machdive_safety` — Pause, resume, or update sensitive-window RAM privacy redaction rules.

### Mode B: Portable CLI Runner (Any Agent with Shell Access)
```bash
python skills/machdive/scripts/machdive_runner.py status
python skills/machdive/scripts/machdive_runner.py observe --mode foveal --out /tmp/obs.jpg
python skills/machdive/scripts/machdive_runner.py act --json '[{"op":"focus","app":"Notepad"},{"op":"paste","text":"Hello from MachDive!","enter":true}]'
python skills/machdive/scripts/machdive_runner.py clip --seconds 2.0 --out /tmp/action.mp4
```

## Human-First Safety & Privacy Rules

- **Hardware Human Takeover:** If the user moves the physical mouse (>28 px divergence) or presses `ESC` during a batch, MachDive immediately releases all held keys/buttons, pauses, and returns `paused_by_human: true`. Never override or fight human input; ask the user before calling `machdive_safety(action="resume")`.
- **Destructive Guardrail:** High-risk combos (`alt+f4`, `shift+delete`, `win+r`, `ctrl+alt+delete`) are blocked unless `allow_destructive: true` is explicitly set with user intent.
- **RAM Privacy Redaction:** Windows matching `1Password`, `Bitwarden`, `KeePass`, `LastPass`, `Dashlane`, or `Keychain` are automatically masked in RAM before encoding or streaming.

## References

Load only when deeper detail is needed:
- [references/architecture.md](references/architecture.md) — FoveaStream, 16x16 tile differ, DXGI/GDI/SCK/PipeWire, and ReflexBus internals.
- [references/mcp-tools.md](references/mcp-tools.md) — Full parameter schemas and response contracts for all 8 MCP tools.
- [references/reflex-batch-spec.md](references/reflex-batch-spec.md) — Complete catalog of all 26 `ActionStep` operations.
- [references/agent-integrations.md](references/agent-integrations.md) — Setup snippets for Claude Code, Codex, Antigravity, Cursor, Windsurf, Cline, Gemini CLI, and OpenCode.
- [references/safety-privacy.md](references/safety-privacy.md) — Human-takeover preemption, destructive gating, and RAM redaction rules.
