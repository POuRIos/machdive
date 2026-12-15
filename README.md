<p align="center">
  <img src="assets/hero-banner.png" alt="MachDive — Live-Video Desktop Vision, ReflexBus Control & Universal AI Agent Skill" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/POuRIos/machdive/releases"><img src="https://img.shields.io/github/v/release/POuRIos/machdive?color=00e5ff&style=for-the-badge" alt="Release" /></a>
  <a href="https://github.com/POuRIos/machdive/actions"><img src="https://img.shields.io/github/actions/workflow/status/POuRIos/machdive/ci.yml?branch=main&style=for-the-badge" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10b981?style=for-the-badge" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-38bdf8?style=for-the-badge" alt="Platforms" />
</p>

**MachDive** is an open-source, sub-millisecond **live-video desktop vision and reflex control engine** packaged as a native Rust binary, a Model Context Protocol (MCP) server, a Python SDK, live multimodal WebSocket bridges, and a **universal AI Agent Skill** (`SKILL.md`).

Traditional computer-use tools (like `agent-desktop`) cold-spawn a CLI process for every action and poll full-screen PNG screenshots after every click. Proprietary cloud products (like OpenAI's **Skydive**) are locked to macOS inside a single vendor app, enforce strict weekly hour quotas, and rely purely on pixel streams without hybrid accessibility grounding.

MachDive breaks both bottlenecks:
- **FoveaStream (Live GPU Ring Buffer):** Captures continuously into a 180-frame RAM ring buffer (zero disk I/O) and runs a **16x16 tile luminance + edge-hash motion differ in `0.19 ms`** per 1080p frame.
- **Foveal Delta Vision (`mode="foveal"`):** Sends a compact peripheral overview paired with a **1:1 native-resolution crop** of only the changed region — cutting payload size by **65.7%** vs full-screen PNGs while preserving pixel-perfect readability.
- **Temporal Motion Filmstrip (`mode="filmstrip"`):** Stitches 4–6 live keyframes (`T-1200ms` → `LIVE`) into a single contact sheet so any vision-capable agent perceives real-time UI motion in one turn.
- **Zero-Disk H.264 MP4 Micro-Clips (`machdive_clip`):** Pipes raw ring-buffer frames straight to FFmpeg (`h264_nvenc` / `h264_qsv` / `libx264`) for instant video inspection.
- **ReflexBus Atomic Batches (`machdive_act`):** Executes up to 64 window, pointer, keyboard, UTF-16 clipboard `paste`, and GPU-driven `wait_motion` / `wait_settle` steps in a single localhost IPC call — **20.6x faster** telemetry than `agent-desktop screenshot`.
- **Hybrid Perception Fusion:** Fuses live video frames with per-monitor DPI-aware Windows UI Automation (`IUIAutomation`) bounding boxes and Set-of-Mark `[1]`, `[2]` badges.
- **Human-First Safety & MachHUD:** Preempts immediately on physical mouse movement (`>28 px`) or `ESC`, blocks destructive hotkeys by default, masks password-manager windows in RAM, and renders a transparent click-through desktop overlay (`MachHUD`) + embedded Live Web Cockpit (`GET /`).

---

## MachDive vs. OpenAI Skydive vs. `agent-desktop`

| Capability | **MachDive (Open Source)** | OpenAI Skydive *(Published Spec)* | `agent-desktop` *(CLI)* |
| :--- | :---: | :---: | :---: |
| **License & Lock-In** | **MIT, Self-Hosted, Model-Agnostic** | Proprietary, ChatGPT App Only | Apache-2.0, CLI-only |
| **OS Support** | **Windows, macOS, Linux** | macOS only at launch | Windows, macOS, Linux |
| **Live Video Ring Buffer** | **Yes (180 frames in RAM + MJPEG/WS/MP4)** | Yes (cloud-streamed) | No (discrete PNG snapshots) |
| **Sub-ms Motion Engine** | **Yes (`0.19 ms` 16x16 tile differ)** | Model-side inference | No |
| **Foveal Delta + Filmstrip** | **Yes (`-65.7%` payload)** | No | No |
| **Hybrid Accessibility + Video** | **Yes (UIA + SoM + Live Video)** | Pure pixel stream | Accessibility tree + static PNG |
| **GPU-Driven `wait_settle` Batches** | **Yes (16 ms GPU wake, 64 steps/call)** | Continuous stream | Polling / discrete CLI calls |
| **On-Screen Overlay & Cockpit** | **Yes (`MachHUD` + Live Web Cockpit)** | macOS overlay | Debug HTML only |
| **Usage Quotas** | **None (local hardware)** | Weekly hour caps | None |
| **Universal Agent Support** | **Claude, Codex, Antigravity, Cursor, Windsurf, Cline, Gemini CLI, OpenCode** | ChatGPT Desktop only | Skill/CLI only |

---

## Measured Live Benchmarks (Windows 1920x1080)

All measurements below were captured live on Windows (`1920x1080`, `Rust 1.100`, `Python 3.13`, `NVENC`) using [`benchmarks/bench_suite.py`](benchmarks/bench_suite.py) and saved in [`benchmarks/results/windows-live-benchmark.json`](benchmarks/results/windows-live-benchmark.json).

<p align="center">
  <img src="assets/benchmark-comparison.png" alt="MachDive Measured Windows Performance" width="96%" />
</p>

| Metric | **MachDive** | `agent-desktop` (Measured) | Speedup / Savings |
| :--- | :---: | :---: | :---: |
| **16x16 Tile Motion Diff (1080p)** | **`0.19 ms`** | N/A | Real-time motion awareness |
| **Telemetry Observation** | **`29.0 ms`** | `598.3 ms` (`screenshot`) | **20.6x faster** |
| **Foveal Observation** | **`62.1 ms`** | `598.3 ms` (`screenshot`) | **9.6x faster** |
| **Window Enumeration** | **`27.9 ms`** | `224.1 ms` (`list-windows`) | **8.0x faster** |
| **Payload Size** | **`117.7 KB`** (`foveal`) | `342.7 KB` (`PNG`) | **65.7% smaller** |
| **E2E Notepad + H.264 MP4 Clip** | **`2,712.9 ms`** (`h264_nvenc`) | N/A | Verified via `ffprobe` |

---

## Architecture

<p align="center">
  <img src="assets/architecture-diagram.png" alt="MachDive Architecture" width="96%" />
</p>

```mermaid
flowchart LR
    OS["OS Display (DXGI / GDI / macOS / Linux)"] --> RING["FoveaStream 180-Frame RAM Ring"]
    RING --> DIFF["16x16 Tile Motion Differ (0.19 ms)"]
    DIFF --> FOVEA["Foveal / Filmstrip / MJPEG / WS / H.264 MP4"]
    A11Y["Per-Monitor DPI UIA + Window Tree"] --> FOVEA
    FOVEA --> MCP["Universal MCP (stdio + HTTP) & Agent Skill"]
    MCP --> RB["ReflexBus (64-step Atomic Batches + wait_settle)"]
    RB --> SAFE["Human-First Safety Guard (ESC / Cursor Takeover / RAM Redaction)"]
    SAFE --> HUD["MachHUD Desktop Overlay & Live Web Cockpit"]
```

---

## Quick Installation

### 1. Install Skill + Native Binary

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/POuRIos/machdive/main/scripts/install.ps1 | iex
```
Or clone and install for a specific agent (`all | claude | codex | antigravity | cursor | windsurf | gemini | opencode`):
```powershell
git clone https://github.com/POuRIos/machdive.git
cd machdive
.\scripts\install.ps1 -Agent all
```

**macOS / Linux:**
```bash
git clone https://github.com/POuRIos/machdive.git
cd machdive
bash scripts/install.sh --agent all
```

**Agent Skills CLI (`skills.sh`):**
```bash
npx skills add POuRIos/machdive
```

### 2. Connect MCP to Any AI Agent

Ready-to-use MCP configs are in [`configs/mcp/`](configs/mcp/):
- **Claude Code:** [`configs/mcp/claude-code.json`](configs/mcp/claude-code.json) (or install as plugin via [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json))
- **OpenAI Codex CLI:** [`configs/mcp/codex.toml`](configs/mcp/codex.toml)
- **Google Antigravity:** [`configs/mcp/antigravity.json`](configs/mcp/antigravity.json)
- **Cursor / Windsurf / Cline / Gemini CLI:** [`configs/mcp/`](configs/mcp/)

---

## Quick Start

```bash
# 1. Verify GPU capture, DPI awareness, and FFmpeg
machdive doctor

# 2. Start the persistent FoveaStream + ReflexBus daemon (opens Live Cockpit at http://127.0.0.1:17420)
machdive daemon --fps 30

# 3. Capture a Foveal Delta Vision frame (overview + 1:1 crop of changed region)
machdive observe --mode foveal --out foveal.jpg

# 4. Run an atomic ReflexBus batch with GPU visual-settle synchronization
machdive act --json '[{"op":"focus","app":"Notepad"},{"op":"paste","text":"Hello from MachDive!","enter":true},{"op":"wait_settle","quiet_ms":90}]'

# 5. Export a live H.264 MP4 micro-clip from the RAM ring buffer
machdive clip --seconds 2.0 --out recent.mp4
```

### Live Multimodal Model Bridges
Stream live foveal frames straight into real-time multimodal WebSocket models:
```bash
# Google Gemini Live API
GEMINI_API_KEY=... python bridges/gemini_live_bridge.py "Open Notepad and write a status note"

# OpenAI Realtime API
OPENAI_API_KEY=... python bridges/openai_realtime_bridge.py "Inspect the active window"
```

---

## Documentation
- [Architecture Deep Dive](docs/ARCHITECTURE.md)
- [Benchmark Methodology & Raw Results](docs/BENCHMARKS.md)
- [Cross-Agent Compatibility Matrix](docs/AGENT_COMPATIBILITY.md)
- [Safety, Privacy & Threat Model](docs/SECURITY_MODEL.md)
- [Universal Skill Spec](skills/machdive/SKILL.md)
- [Contributing](CONTRIBUTING.md) • [Security](SECURITY.md) • [Changelog](CHANGELOG.md) • [MIT License](LICENSE)
