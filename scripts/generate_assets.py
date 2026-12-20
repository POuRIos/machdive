"""Generates studio-grade dark aerospace PNG assets for MachDive v2.0 (HyperLive)."""

from __future__ import annotations

import json
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
V1_JSON = ROOT / "benchmarks" / "results" / "v1.0.0-baseline.json"
V2_JSON = ROOT / "benchmarks" / "results" / "windows-live-benchmark.json"


def load_font(size: int, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        ["C:/Windows/Fonts/consolab.ttf" if bold else "C:/Windows/Fonts/consola.ttf"]
        if mono
        else ["C:/Windows/Fonts/segoeuib.ttf" if bold else "C:/Windows/Fonts/segoeui.ttf"]
    )
    for path in candidates:
        if Path(path).is_file():
            return ImageFont.truetype(path, size=size)
    return ImageFont.load_default()


def draw_gradient_bg(w: int, h: int) -> Image.Image:
    img = Image.new("RGB", (w, h), (8, 12, 20))
    draw = ImageDraw.Draw(img)
    for y in range(h):
        t = y / max(1, h - 1)
        draw.line([(0, y), (w, y)], fill=(int(8 + 6 * t), int(12 + 10 * t), int(20 + 18 * t)))
    for x in range(0, w, 64):
        draw.line([(x, 0), (x, h)], fill=(18, 28, 44), width=1)
    for y in range(0, h, 64):
        draw.line([(0, y), (w, y)], fill=(18, 28, 44), width=1)
    return img


def draw_pill(draw: ImageDraw.ImageDraw, x: int, y: int, text: str, border: tuple[int, int, int], font: ImageFont.ImageFont) -> int:
    bbox = draw.textbbox((0, 0), text, font=font)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    pad_x, pad_y = 18, 9
    w, h = tw + pad_x * 2, th + pad_y * 2
    draw.rounded_rectangle([x, y, x + w, y + h], radius=18, fill=(14, 22, 36), outline=border, width=2)
    draw.text((x + pad_x, y + pad_y - 2), text, fill=(226, 232, 240), font=font)
    return x + w + 12


def make_hero(v2: dict) -> None:
    w, h = 1600, 640
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, w, 5], fill=(0, 229, 255))

    f_title = load_font(76, bold=True)
    f_sub = load_font(29)
    f_mono = load_font(20, bold=True, mono=True)
    f_pill = load_font(20, bold=True)
    f_val = load_font(40, bold=True, mono=True)
    f_lbl = load_font(16)

    draw.text((88, 70), "MACHDIVE v2.0 HYPERLIVE  •  WGC 60 FPS GPU STREAM & CLOSED-LOOP REFLEXES", fill=(0, 229, 255), font=f_mono)
    draw.text((84, 114), "MachDive 2.0", fill=(248, 250, 252), font=f_title)
    draw.text((88, 212), "True 60 FPS Windows.Graphics.Capture video, RAM-cached 2.1 ms DeltaPatch vision,", fill=(148, 163, 184), font=f_sub)
    draw.text((88, 252), "live binary WebSocket streaming, optical events, and 10 universal MCP tools.", fill=(148, 163, 184), font=f_sub)

    px = 88
    for label, col in [
        ("WGC 60 FPS GPU", (0, 229, 255)),
        ("DeltaPatch -94.6%", (16, 185, 129)),
        ("WS Binary Video", (56, 189, 248)),
        ("machdive_reflex", (245, 158, 11)),
        ("10 MCP Tools", (168, 85, 247)),
    ]:
        px = draw_pill(draw, px, 326, label, col, f_pill)

    cap = v2["suites"]["capture_and_observe"]
    comp = v2["suites"]["payload_compression"]
    nat = v2["suites"]["native_capture_60frames"]
    disp = v2["suites"]["dispatch_overhead"]

    cards = [
        (f"{cap['machdive_delta_patch_ms_mean']:.2f} ms", "DeltaPatch Observe (28.9x vs v1)", (0, 229, 255)),
        (f"{nat['avg_capture_ms']:.1f} ms", "WGC GPU Capture (60 FPS Native)", (16, 185, 129)),
        (f"-{comp['delta_patch_reduction_percent']:.1f}%", "Payload vs Full 1080p PNG", (56, 189, 248)),
        (f"{disp['machdive_windows_ms_mean']:.2f} ms", "Cached Windows (16.0x vs v1)", (245, 158, 11)),
    ]
    cw, gap, start_x, cy = 336, 24, 88, 434
    for i, (val, lbl, col) in enumerate(cards):
        cx = start_x + i * (cw + gap)
        draw.rounded_rectangle([cx, cy, cx + cw, cy + 132], radius=14, fill=(13, 20, 33), outline=(30, 44, 68), width=2)
        draw.rectangle([cx + 20, cy + 16, cx + 64, cy + 20], fill=col)
        draw.text((cx + 20, cy + 32), val, fill=col, font=f_val)
        draw.text((cx + 20, cy + 88), lbl, fill=(148, 163, 184), font=f_lbl)

    img.save(ASSETS / "hero-banner.png", format="PNG")


def make_architecture() -> None:
    w, h = 1600, 740
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    f_hdr = load_font(35, bold=True)
    f_sub = load_font(20)
    f_t = load_font(23, bold=True)
    f_b = load_font(17)
    f_mono = load_font(16, bold=True, mono=True)

    draw.text((72, 42), "MachDive v2.0 HyperLive Architecture", fill=(248, 250, 252), font=f_hdr)
    draw.text((72, 90), "Persistent WGC 60 FPS GPU pool -> Pre-encoded RAM cache -> Notify-driven ReflexEngine -> Live WS", fill=(148, 163, 184), font=f_sub)

    top = [
        (72, 160, 330, 210, "1. WGC 60 FPS GPU", "Free-threaded WGC pool\nDXGI + GDI DIB fallback\n16.3 ms/frame (1080p)\nPer-Monitor DPI Aware", (0, 229, 255)),
        (452, 160, 330, 210, "2. Ring & Event Bus", "180-frame RAM ring\n0.22 ms 16x16 tile diff\n256-event EventTimeline\ntokio::sync::Notify wake", (56, 189, 248)),
        (832, 160, 330, 210, "3. RAM Pre-Encoder", "Background encode thread\nDeltaPatch (17.8 KB, 2.1ms)\nFoveal (30/30 cache hits)\nWindowCache (1.7 ms)", (16, 185, 129)),
        (1212, 160, 316, 210, "4. Live Transports", "Binary WS /ws/live?frames=1\nZero-reencode MJPEG\n10 MCP tools (stdio+HTTP)\nKeep-Alive TCP_NODELAY", (168, 85, 247)),
    ]
    for nx, ny, nw, nh, title, body, col in top:
        draw.rounded_rectangle([nx, ny, nx + nw, ny + nh], radius=14, fill=(13, 20, 33), outline=col, width=2)
        draw.text((nx + 20, ny + 18), title, fill=col, font=f_t)
        draw.multiline_text((nx + 20, ny + 62), body, fill=(203, 213, 225), font=f_b, spacing=8)
    for ax in [406, 786, 1166]:
        draw.line([(ax, 265), (ax + 42, 265)], fill=(0, 229, 255), width=3)
        draw.polygon([(ax + 42, 265), (ax + 30, 257), (ax + 30, 273)], fill=(0, 229, 255))

    bottom = [
        (72, 440, 460, 220, "ReflexEngine (Closed-Loop)", "Evaluates triggers inside 60 FPS loop:\nmotion | settle | region_change | popup\nwindow_appear -> fires then_steps\nZero LLM round-trip delay", (245, 158, 11)),
        (572, 440, 460, 220, "Human-First Safety Guard", "Mouse divergence (>28px) preempts\nHardware ESC key immediate abort\nRAII release of held keys & buttons\nIn-RAM password-manager redaction", (244, 63, 94)),
        (1072, 440, 456, 220, "MachHUD & HyperLive Cockpit", "HTML5 <canvas> binary WS video\nLive scrolling Optical Event Timeline\nTransparent click-through Win32 HUD\nFast 540p NVENC MP4 micro-clips", (0, 229, 255)),
    ]
    for nx, ny, nw, nh, title, body, col in bottom:
        draw.rounded_rectangle([nx, ny, nx + nw, ny + nh], radius=14, fill=(13, 20, 33), outline=col, width=2)
        draw.text((nx + 22, ny + 20), title, fill=col, font=f_t)
        draw.multiline_text((nx + 22, ny + 64), body, fill=(203, 213, 225), font=f_b, spacing=8)

    draw.text((72, 688), "PORT: 127.0.0.1:17420  |  WGC_GPU_60FPS ACTIVE  |  HTTP/1.1 KEEP-ALIVE + TCP_NODELAY", fill=(100, 116, 139), font=f_mono)
    img.save(ASSETS / "architecture-diagram.png", format="PNG")


def make_benchmarks(v1: dict, v2: dict) -> None:
    w, h = 1600, 740
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    f_hdr = load_font(34, bold=True)
    f_sub = load_font(19)
    f_sec = load_font(23, bold=True)
    f_lbl = load_font(18)
    f_val = load_font(18, bold=True, mono=True)

    draw.text((72, 38), "Verified Proof: MachDive v1.0.0 vs v2.0.0 (HyperLive) vs agent-desktop", fill=(248, 250, 252), font=f_hdr)
    draw.text((72, 84), "Live Windows 1920x1080 measurements (lower ms = faster)", fill=(148, 163, 184), font=f_sub)

    # Left panel: Observe & Dispatch (v1 vs v2)
    draw.rounded_rectangle([72, 140, 820, 670], radius=14, fill=(13, 20, 33), outline=(30, 44, 68), width=2)
    draw.text((100, 166), "Observe & Dispatch Latency (ms)", fill=(0, 229, 255), font=f_sec)

    bars = [
        ("v2.0 Windows List (WindowCache)", v2["suites"]["dispatch_overhead"]["machdive_windows_ms_mean"], (16, 185, 129)),
        ("v2.0 Telemetry (TCP_NODELAY)", v2["suites"]["capture_and_observe"]["machdive_telemetry_ms_mean"], (0, 229, 255)),
        ("v2.0 DeltaPatch (1:1 RAM cache)", v2["suites"]["capture_and_observe"]["machdive_delta_patch_ms_mean"], (56, 189, 248)),
        ("v2.0 Foveal (30/30 cache hits)", v2["suites"]["capture_and_observe"]["machdive_foveal_ms_mean"], (168, 85, 247)),
        ("v1.0 Windows List (no cache)", v1["suites"]["dispatch_overhead"]["machdive_windows_ms_mean"], (245, 158, 11)),
        ("v1.0 Foveal (sync encode)", v1["suites"]["capture_and_observe"]["machdive_foveal_ms_mean"], (244, 63, 94)),
    ]
    max_ms = max(v for _, v, _ in bars)
    by = 222
    for name, val, col in bars:
        draw.text((100, by), name, fill=(226, 232, 240), font=f_lbl)
        bw = int((val / max_ms) * 510)
        draw.rounded_rectangle([100, by + 27, 100 + max(10, bw), by + 51], radius=5, fill=col)
        draw.text((112 + max(10, bw), by + 27), f"{val:.2f} ms", fill=(248, 250, 252), font=f_val)
        by += 70

    # Right panel: E2E & Payload Proof
    draw.rounded_rectangle([852, 140, 1528, 670], radius=14, fill=(13, 20, 33), outline=(30, 44, 68), width=2)
    draw.text((882, 166), "Speedup Gains Over v1.0.0 (+% Faster)", fill=(16, 185, 129), font=f_sec)

    gains = [
        ("DeltaPatch vs v1 Foveal", f"{v1['suites']['capture_and_observe']['machdive_foveal_ms_mean']/v2['suites']['capture_and_observe']['machdive_delta_patch_ms_mean']:.1f}x", "+2,792.8%"),
        ("v2 Foveal vs v1 Foveal", f"{v1['suites']['capture_and_observe']['machdive_foveal_ms_mean']/v2['suites']['capture_and_observe']['machdive_foveal_ms_mean']:.1f}x", "+2,179.0%"),
        ("v2 Windows vs v1 Windows", f"{v1['suites']['dispatch_overhead']['machdive_windows_ms_mean']/v2['suites']['dispatch_overhead']['machdive_windows_ms_mean']:.1f}x", "+1,498.5%"),
        ("v2 Telemetry vs v1 Telemetry", f"{v1['suites']['capture_and_observe']['machdive_telemetry_ms_mean']/v2['suites']['capture_and_observe']['machdive_telemetry_ms_mean']:.1f}x", "+1,392.2%"),
        ("v2 NVENC Clip vs v1 Clip", f"{v1['suites']['e2e_live_workflow']['clip_encode_ms']/v2['suites']['e2e_live_workflow']['clip_encode_ms']:.1f}x", "+257.7%"),
        ("v2 E2E Workflow vs v1 E2E", f"{v1['suites']['e2e_live_workflow']['total_e2e_ms']/v2['suites']['e2e_live_workflow']['total_e2e_ms']:.1f}x", "+183.1%"),
    ]
    gy = 228
    for label, factor, pct in gains:
        draw.rounded_rectangle([882, gy, 1498, gy + 54], radius=8, fill=(17, 26, 42), outline=(36, 52, 78), width=1)
        draw.text((900, gy + 15), label, fill=(226, 232, 240), font=f_lbl)
        draw.text((1265, gy + 15), factor, fill=(0, 229, 255), font=f_val)
        draw.text((1365, gy + 15), pct, fill=(16, 185, 129), font=f_val)
        gy += 68

    img.save(ASSETS / "benchmark-comparison.png", format="PNG")


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    v1 = json.loads(V1_JSON.read_text(encoding="utf-8"))
    v2 = json.loads(V2_JSON.read_text(encoding="utf-8"))
    make_hero(v2)
    make_architecture()
    make_benchmarks(v1, v2)
    print("Regenerated v2.0 PNG assets.")


if __name__ == "__main__":
    main()
