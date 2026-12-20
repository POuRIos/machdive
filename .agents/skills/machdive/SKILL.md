---
name: machdive
description: >
  Operate any desktop application in real time with MachDive v2.0 HyperLive: a persistent 60 FPS
  Windows.Graphics.Capture (WGC) GPU video ring buffer, pre-encoded RAM DeltaPatch & Foveal Delta
  Vision, optical event timeline, sub-20ms closed-loop visual reflexes (`machdive_reflex`), live
  binary WebSocket video streaming (`/ws/live?frames=1`), atomic `ReflexBus` batches, and MachHUD.
  Use whenever an AI agent needs to see, watch, stream, or control the desktop: click, drag,
  scroll, type/paste, react instantly to popups/animations, export fast H.264 MP4 clips, or manage
  windows across Windows, macOS, and Linux. Triggers on: "control mouse", "control keyboard",
  "desktop automation", "computer use", "click button", "fill form", "watch screen", "live video",
  "delta patch", "foveal observe", "machdive", "visual reflex", "record screen clip", or any GUI task.
---

# MachDive v2.0 (HyperLive) — True Live-Video Desktop Control

MachDive v2.0 **is NOT a screenshot-polling CLI**. It runs a persistent **60 FPS GPU video engine (`Windows.Graphics.Capture` free-threaded pool → DXGI → GDI fallback)** with a background pre-encoded RAM frame cache, a live **Optical Event Timeline**, and **closed-loop local visual reflexes (`machdive_reflex`)** that react directly inside the 60 FPS video loop with zero LLM round-trip.

## Core Mental Model: The Live-Video Reactive Loop

Stop taking full-screen screenshots after every click! Use these 3 HyperLive primitives:

1. **Perceive Without Polling (`machdive_events` + `delta_patch` / `foveal` cache hits)**
   - Call `machdive_events(since_id=N)` to inspect live optical events (`window_focus_changed`, `popup_appeared`, `region_mutated`, `motion_started`, `ui_settled`, `reflex_fired`) in `< 3 ms` with **zero image decoding**.
   - Call `machdive_observe(mode="delta_patch")` when you only need the changed region at 1:1 native resolution (pre-encoded in RAM, `< 5 ms`, tiny payload).
   - Call `machdive_observe(mode="foveal")` when you want the peripheral overview + 1:1 crop (pre-encoded in RAM, `< 5 ms`).
   - Call `machdive_observe(mode="filmstrip")` to see 4–6 temporal keyframes stitched into one contact sheet.

2. **Delegate Reactive Loops to Local GPU (`machdive_reflex`)**
   - Whenever an action must wait for a popup, window, or animation and then immediately click/paste, **do NOT bounce through the LLM**. Arm `machdive_reflex`:
     ```json
     {
       "trigger": { "kind": "window_appear", "app": "Notepad" },
       "then_steps": [
         { "op": "focus", "app": "Notepad" },
         { "op": "paste", "text": "Fired by live WGC visual reflex!", "enter": true }
       ],
       "timeout_ms": 5000
     }
     ```
   - The daemon wakes up via `Notify` on the exact GPU frame the condition matches and fires `then_steps` in milliseconds!

3. **Stream True Live Video (`/ws/live?frames=1` or `machdive_clip`)**
   - Real-time multimodal agents connect directly to `ws://127.0.0.1:17420/ws/live?frames=1&fps=30&mode=delta&token=...` for binary JPEG video frames + JSON optical events at up to 60 FPS.
   - Use `machdive_clip(seconds=1.5)` for fast 2x-downscaled hardware `h264_nvenc` MP4 micro-clips.

## MCP Tools (10 Total — `stdio` & HTTP `/mcp`)
- `machdive_status` — Backend (`wgc_gpu_60fps`), FPS, ring depth, cache & safety state.
- `machdive_observe` — Pre-encoded `delta_patch` | `foveal` | `filmstrip` | `annotated` | `full` | `telemetry_only`.
- `machdive_events` — Live optical event timeline (`since_id`, `limit`).
- `machdive_reflex` — Closed-loop visual trigger → immediate `ReflexBus` execution.
- `machdive_watch` — Sub-ms `Notify`-driven async wait (`settle` | `motion` | `region_change`).
- `machdive_act` — Up to 64 atomic window/pointer/keyboard/paste steps (`settle_after=false` by default for instant speed!).
- `machdive_clip` — Fast downscaled H.264 MP4 micro-clip from RAM ring buffer.
- `machdive_windows` — Cached displays, windows (`< 3 ms`), and optional UIA elements.
- `machdive_hud` — Transparent click-through desktop overlay (`MachHUD`).
- `machdive_safety` — Human-takeover pause/resume & RAM privacy blocklist.

## Portable CLI Runner (Talks Directly to Warm Daemon via `TCP_NODELAY`)
```bash
python skills/machdive/scripts/machdive_runner.py status
python skills/machdive/scripts/machdive_runner.py observe --mode delta_patch --out /tmp/patch.jpg
python skills/machdive/scripts/machdive_runner.py events --since-id 0
python skills/machdive/scripts/machdive_runner.py act --json '[{"op":"focus","app":"Notepad"},{"op":"paste","text":"Hello HyperLive!","enter":true}]'
python skills/machdive/scripts/machdive_runner.py reflex --json '{"trigger":{"kind":"motion"},"then_steps":[{"op":"sleep","ms":1}]}'
```

## Safety & Privacy Rules
- Physical mouse divergence (`>28 px`) or `ESC` immediately pauses execution, releases all held keys/buttons (`RAII`), and returns `paused_by_human: true`.
- Destructive combos (`alt+f4`, `shift+delete`, `win+r`, `ctrl+alt+delete`) are blocked unless `allow_destructive: true`.
- Sensitive windows (`1Password`, `Bitwarden`, `KeePass`, `LastPass`, `Dashlane`, `Keychain`) are masked in RAM before encoding or streaming.

## References
- [references/architecture.md](references/architecture.md)
- [references/mcp-tools.md](references/mcp-tools.md)
- [references/reflex-batch-spec.md](references/reflex-batch-spec.md)
- [references/agent-integrations.md](references/agent-integrations.md)
- [references/safety-privacy.md](references/safety-privacy.md)
