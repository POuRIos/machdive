<p align="center">
  <img src="assets/hero-banner.png" alt="MachDive v2.0 HyperLive — 60 FPS Live-Video Desktop Vision & Closed-Loop Reflexes" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/POuRIos/machdive/releases"><img src="https://img.shields.io/github/v/release/POuRIos/machdive?color=00e5ff&style=for-the-badge" alt="Release" /></a>
  <a href="https://github.com/POuRIos/machdive/actions"><img src="https://img.shields.io/github/actions/workflow/status/POuRIos/machdive/ci.yml?branch=main&style=for-the-badge" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10b981?style=for-the-badge" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/capture-WGC%2060%20FPS%20GPU-38bdf8?style=for-the-badge" alt="WGC 60 FPS" />
</p>

**MachDive v2.0 ("HyperLive")** is an open-source, **true 60 FPS live-video desktop vision and closed-loop reflex engine** packaged as a native Rust binary, a 10-tool Model Context Protocol (MCP) server, a persistent HTTP/1.1 keep-alive (`TCP_NODELAY`) Python SDK, live binary WebSocket multimodal bridges, and a **universal AI Agent Skill** (`SKILL.md`).

---

## Verified Proof: v1.0.0 → v2.0.0 (HyperLive)

Every metric below was measured live on Windows `1920x1080` (`Rust 1.100`, `Python 3.13`, `h264_nvenc`). Full raw JSONs: [`v1.0.0-baseline.json`](benchmarks/results/v1.0.0-baseline.json) and [`windows-live-benchmark.json`](benchmarks/results/windows-live-benchmark.json). Proof report: [`V1_VS_V2_PROOF.md`](benchmarks/results/V1_VS_V2_PROOF.md).

<p align="center">
  <img src="assets/benchmark-comparison.png" alt="MachDive v1.0.0 vs v2.0.0 Proof Benchmark" width="96%" />
</p>

| Metric | v1.0.0 | **v2.0.0 (HyperLive)** | Speedup Factor | Improvement % |
| :--- | :---: | :---: | :---: | :---: |
| **Native Frame Capture (60f avg)** | `33.04 ms` (`gdi_bitblt_dib`) | **`16.35 ms` (`wgc_gpu_60fps`)** | **2.02x** | **+102.1%** |
| **Telemetry Observe (warm IPC)** | `29.01 ms` | **`1.94 ms`** | **14.92x** | **+1,392.2%** |
| **Foveal Observe (RAM cache)** | `62.08 ms` | **`2.72 ms`** (`30/30` hits) | **22.79x** | **+2,179.0%** |
| **DeltaPatch Observe (`17.8 KB`)** | `62.08 ms` (`foveal`) | **`2.15 ms`** (**`-94.6%`** vs PNG) | **28.93x** | **+2,792.8%** |
| **Status Dispatch (`TCP_NODELAY`)** | `20.64 ms` | **`1.86 ms`** | **11.11x** | **+1,010.8%** |
| **Windows List (`WindowCache`)** | `27.86 ms` | **`1.74 ms`** | **15.98x** | **+1,498.5%** |
| **H.264 NVENC Clip Encode** | `1,942.58 ms` | **`543.12 ms`** | **3.58x** | **+257.7%** |
| **E2E Live Notepad + MP4 Clip** | `2,712.86 ms` | **`958.17 ms`** | **2.83x** | **+183.1%** |

- **vs `agent-desktop screenshot` (`415.1 ms` measured live):** MachDive `delta_patch` (`2.15 ms`) is **193x faster** and `94.6%` smaller!
- **True Live Binary Video WebSocket (`/ws/live?frames=1`):** Streamed **92 live binary JPEG frames + 93 optical telemetry messages** over WebSocket during the live test.
- **Closed-Loop Visual Reflex (`machdive_reflex`):** Watches `window_appear` / `motion` / `popup` / `region_change` inside the 60 FPS GPU loop via `tokio::sync::Notify` and fires `then_steps` in milliseconds with **zero LLM round-trip**.

---

## Architecture

<p align="center">
  <img src="assets/architecture-diagram.png" alt="MachDive v2.0 HyperLive Architecture" width="96%" />
</p>

## What Changed in v2.0.0 ("HyperLive")
- **Persistent `Windows.Graphics.Capture` (`wgc_gpu_60fps`) Free-Threaded Pool:** Automatically adapts across single-GPU, multi-GPU, and CPU-only systems (`WGC -> DXGI -> GDI` on Windows; native macOS/Linux backends; `NVENC -> QSV -> libx264` fallback), replacing `33 ms` GDI fallback with native **`~16 ms` (60 FPS)** capture where supported.
- **Background `LiveFrameCache` & `WindowCache`:** Pre-encodes `delta_patch`, `foveal`, and `stream` JPEGs in RAM once per dirty frame (`30/30` cache hits in `2.72 ms`) and refreshes windows asynchronously (`1.74 ms`).
- **New `delta_patch` Observation Mode:** 1:1 native-resolution crop of only the changed region (`17.8 KB`, **`-94.6%`** payload vs full 1080p PNG).
- **Live Optical Event Timeline (`machdive_events`):** Tracks `window_focus_changed`, `popup_appeared`, `region_mutated`, `motion_started`, `ui_settled`, and `reflex_fired` continuously.
- **Closed-Loop Visual Reflex (`machdive_reflex`):** Executes `then_steps` immediately when a GPU visual trigger fires — zero LLM polling!
- **True Live Binary Video WebSocket (`/ws/live?frames=1`) + HTML5 `<canvas>` Cockpit:** Streams real binary JPEG frames alongside optical events; both `gemini_live_bridge.py` and `openai_realtime_bridge.py` consume it directly.
- **HTTP/1.1 Keep-Alive + `TCP_NODELAY` Python Client & Warm Native CLI:** Drops per-call IPC overhead from `~25 ms` to **`1.7–1.9 ms`**.
- **2x-Downscaled Fast `h264_nvenc` MP4 Clips:** Encodes live ring-buffer clips **`3.58x` faster** (`543 ms` vs `1,943 ms`).

---

## Quick Start

```bash
# 1. Verify WGC 60 FPS GPU capture, DPI awareness, and FFmpeg
machdive doctor

# 2. Start persistent HyperLive daemon (Live <canvas> Cockpit at http://127.0.0.1:17420)
machdive daemon --fps 60

# 3. Read live optical events (zero image decode)
machdive events --since-id 0

# 4. Grab a pre-encoded 1:1 DeltaPatch (2.15 ms, -94.6% payload)
machdive observe --mode delta_patch --out patch.jpg

# 5. Arm a closed-loop visual reflex (fires immediately when Notepad appears)
machdive reflex --json '{"trigger":{"kind":"window_appear","app":"Notepad"},"then_steps":[{"op":"focus","app":"Notepad"},{"op":"paste","text":"Hello from MachDive v2.0!","enter":true}]}'

# 6. Export a fast H.264 NVENC MP4 micro-clip from RAM
machdive clip --seconds 1.5 --out recent.mp4
```

### Universal Installation
- **Windows:** `.\scripts\install.ps1 -Agent all`
- **macOS / Linux:** `bash scripts/install.sh --agent all`
- **Skills CLI:** `npx skills add POuRIos/machdive`
- **MCP Configs:** Ready-to-use files in [`configs/mcp/`](configs/mcp/) for Claude Code, Codex CLI, Antigravity, Cursor, Windsurf, Cline, and Gemini CLI.

---

## Documentation
- [v1.0.0 vs v2.0.0 Proof Report](benchmarks/results/V1_VS_V2_PROOF.md)
- [Architecture Deep Dive](docs/ARCHITECTURE.md)
- [Benchmark Methodology](docs/BENCHMARKS.md)
- [Cross-Agent Compatibility](docs/AGENT_COMPATIBILITY.md)
- [Security & Privacy Model](docs/SECURITY_MODEL.md)
- [Changelog](CHANGELOG.md) • [MIT License](LICENSE)
