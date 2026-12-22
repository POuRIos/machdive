"""Generates device-agnostic dark aerospace PNG assets for MachDive v3.1.1 (Sentinel Hardened)."""

from __future__ import annotations

import json
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
V3_JSON = ROOT / "benchmarks" / "results" / "windows-live-benchmark.json"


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
    pad_x, pad_y = 15, 9
    w, h = tw + pad_x * 2, th + pad_y * 2
    draw.rounded_rectangle([x, y, x + w, y + h], radius=18, fill=(14, 22, 36), outline=border, width=2)
    draw.text((x + pad_x, y + pad_y - 2), text, fill=(226, 232, 240), font=font)
    return x + w + 12


def make_hero(v3: dict) -> None:
    w, h = 1600, 640
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, w, 5], fill=(0, 229, 255))

    f_title = load_font(76, bold=True)
    f_sub = load_font(28)
    f_mono = load_font(20, bold=True, mono=True)
    f_pill = load_font(18, bold=True)
    f_val = load_font(38, bold=True, mono=True)
    f_lbl = load_font(16)

    draw.text((88, 70), "MACHDIVE v3.1.1 SENTINEL HARDENED  •  LIVE-VIDEO DESKTOP VISION & CONTROL", fill=(0, 229, 255), font=f_mono)
    draw.text((84, 114), "MachDive 3.1.1", fill=(248, 250, 252), font=f_title)
    draw.text((88, 212), "Lazy 60 FPS WGC capture, multi-monitor DPI privacy redaction, hardware LL hooks,", fill=(148, 163, 184), font=f_sub)
    draw.text((88, 252), "untruncated SHA-256 approvals, --strict-audit, 11 MCP tools & SLSA immutable releases.", fill=(148, 163, 184), font=f_sub)

    px = 88
    for label, col in [
        ("Lazy WGC 60 FPS", (0, 229, 255)),
        ("Multi-Monitor DPI", (16, 185, 129)),
        ("Untruncated Approvals", (245, 158, 11)),
        ("--strict-audit", (244, 63, 94)),
        ("SLSA Immutable", (56, 189, 248)),
        ("11 MCP Tools", (168, 85, 247)),
    ]:
        px = draw_pill(draw, px, 326, label, col, f_pill)

    nat = v3["suites"]["native_capture_60frames_x5"]
    obs = v3["suites"]["observe_latency_breakdown"]
    e2e = v3["suites"]["e2e_live_task_x5"]
    idle = v3["suites"]["idle_wake_lifecycle_x5"]

    cards = [
        (f"{nat['avg_capture_ms']['mean']:.2f} ms", "WGC Capture (5x60f mean)", (0, 229, 255)),
        (f"{obs['delta_patch_cached_ms']['mean']:.2f} ms", "DeltaPatch Default (q=78)", (16, 185, 129)),
        (f"{idle['idle_ring_memory_mb']['mean']:.1f} MB", "Idle Ring Memory (zeroized)", (56, 189, 248)),
        (f"{e2e['successes']}/{e2e['trials']}", "E2E Live GUI Task Success", (245, 158, 11)),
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

    draw.text((72, 42), "MachDive v3.1.1 Sentinel Hardened Architecture", fill=(248, 250, 252), font=f_hdr)
    draw.text((72, 90), "Lazy WGC + live monitor DPI -> Multi-monitor ingress privacy -> Zeroized RAM ring -> Hardened ReflexBus & 11 MCP tools", fill=(148, 163, 184), font=f_sub)

    top = [
        (72, 160, 330, 210, "1. Lazy WGC Capture", "Starts idle (0% GPU)\nLive GetMonitorInfoW origin\nGetDpiForMonitor scaling\nAuto-stop & DXGI/GDI fallback", (0, 229, 255)),
        (452, 160, 330, 210, "2. Ingress Privacy", "Multi-monitor origin aligned\n27-keyword blocklist/allowlist\n16px drag-pad + 250ms trail\nZeroized BufferPool in RAM", (56, 189, 248)),
        (832, 160, 330, 210, "3. RAM Cache & Audit", "Pre-encoded DeltaPatch/Foveal\n256-event optical timeline\n512-entry AuditLog + JSONL\nOptional --strict-audit (503)", (16, 185, 129)),
        (1212, 160, 316, 210, "4. Live Transports", "Binary WS (single ticket)\n11 MCP tools (stdio + HTTP)\nKeep-Alive TCP_NODELAY SDK\nMinimal /health {\"ok\":true}", (168, 85, 247)),
    ]
    for nx, ny, nw, nh, title, body, col in top:
        draw.rounded_rectangle([nx, ny, nx + nw, ny + nh], radius=14, fill=(13, 20, 33), outline=col, width=2)
        draw.text((nx + 20, ny + 18), title, fill=col, font=f_t)
        draw.multiline_text((nx + 20, ny + 62), body, fill=(203, 213, 225), font=f_b, spacing=8)
    for ax in [406, 786, 1166]:
        draw.line([(ax, 265), (ax + 42, 265)], fill=(0, 229, 255), width=3)
        draw.polygon([(ax + 42, 265), (ax + 30, 257), (ax + 30, 273)], fill=(0, 229, 255))

    bottom = [
        (72, 440, 460, 220, "Sentinel Auth & Approvals", "Admin token NEVER on disk\nFail-closed ACL + atomic replace\n100% untruncated previews (422)\nSHA-256 single-use approval", (245, 158, 11)),
        (572, 440, 460, 220, "Hardware LL Hooks & Lock", "WH_KEYBOARD_LL / WH_MOUSE_LL\nDegraded posture & 3x retry\nChecked SendInput (UIPI)\nFail-closed OpenInputDesktop", (244, 63, 94)),
        (1072, 440, 456, 220, "Reflex, Clips & Provenance", "Single-shot process_name reflex\nBroken-symlink-safe clip staging\nWDA_EXCLUDEFROMCAPTURE HUD\nSLSA Provenance + Immutable Tag", (0, 229, 255)),
    ]
    for nx, ny, nw, nh, title, body, col in bottom:
        draw.rounded_rectangle([nx, ny, nx + nw, ny + nh], radius=14, fill=(13, 20, 33), outline=col, width=2)
        draw.text((nx + 22, ny + 20), title, fill=col, font=f_t)
        draw.multiline_text((nx + 22, ny + 64), body, fill=(203, 213, 225), font=f_b, spacing=8)

    draw.text((72, 688), "PORT: 127.0.0.1:17420  |  WINDOWS PRODUCTION 60 FPS  |  LINUX/MACOS EXPERIMENTAL  |  SLSA IMMUTABLE", fill=(100, 116, 139), font=f_mono)
    img.save(ASSETS / "architecture-diagram.png", format="PNG")


def make_benchmarks(v3: dict) -> None:
    w, h = 1600, 740
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    f_hdr = load_font(34, bold=True)
    f_sub = load_font(19)
    f_sec = load_font(23, bold=True)
    f_lbl = load_font(18)
    f_val = load_font(17, bold=True, mono=True)

    draw.text((72, 38), "MachDive v3.1.1 Honest Self-Measured Latency Breakdown (N = 5 Trials)", fill=(248, 250, 252), font=f_hdr)
    draw.text((72, 84), "Separates warm IPC, default RAM cache, fresh CPU JPEG encode, native WGC capture & 2.5s WS sample", fill=(148, 163, 184), font=f_sub)

    draw.rounded_rectangle([72, 140, 860, 670], radius=14, fill=(13, 20, 33), outline=(30, 44, 68), width=2)
    draw.text((100, 166), "Mean Latency by Operation (ms)", fill=(0, 229, 255), font=f_sec)

    nat = v3["suites"]["native_capture_60frames_x5"]
    obs = v3["suites"]["observe_latency_breakdown"]
    idle = v3["suites"]["idle_wake_lifecycle_x5"]

    bars = [
        ("Telemetry Only (warm IPC)", obs["telemetry_only_ms"]["mean"], (16, 185, 129)),
        ("DeltaPatch (default q=78)", obs["delta_patch_cached_ms"]["mean"], (0, 229, 255)),
        ("Foveal (default q=78, 5/30 hits)", obs["foveal_cached_ms"]["mean"], (56, 189, 248)),
        ("DeltaPatch (fresh CPU encode)", obs["delta_patch_fresh_encode_ms"]["mean"], (168, 85, 247)),
        ("Native WGC Capture (60f avg)", nat["avg_capture_ms"]["mean"], (245, 158, 11)),
        ("Foveal (fresh CPU encode)", obs["foveal_fresh_encode_ms"]["mean"], (244, 63, 94)),
        ("Full JPEG (fresh 1080p q85)", obs["full_jpeg_encode_ms"]["mean"], (251, 113, 133)),
    ]
    max_ms = max(max(v for _, v, _ in bars), 1.0)
    by = 216
    for name, val, col in bars:
        draw.text((100, by), name, fill=(226, 232, 240), font=f_lbl)
        bw = max(14, int((val / max_ms) * 510))
        draw.rounded_rectangle([100, by + 26, 100 + bw, by + 48], radius=4, fill=col)
        draw.text((112 + bw, by + 26), f"{val:.2f} ms", fill=(248, 250, 252), font=f_val)
        by += 62

    draw.rounded_rectangle([892, 140, 1528, 670], radius=14, fill=(13, 20, 33), outline=(30, 44, 68), width=2)
    draw.text((920, 166), "Idle, Stream & E2E Task Summary", fill=(16, 185, 129), font=f_sec)

    ws = v3["suites"]["ws_live_video"]
    e2e = v3["suites"]["e2e_live_task_x5"]
    rows = [
        ("Idle Ring Memory", f"{idle['idle_ring_memory_mb']['mean']:.1f} MB"),
        ("Active Ring Memory", f"{idle['active_ring_memory_mb']['mean']:.1f} MB"),
        ("Cold Wake (backend init)", f"{idle['wake_backend_init_ms']['mean']:.1f} ms"),
        ("WS Streamed FPS (2.5s)", f"{ws['streamed_fps']:.2f} FPS"),
        ("WS Frame Age (mean)", f"{ws['frame_age_ms']['mean']:.1f} ms"),
        ("E2E Task Success Rate", f"{e2e['successes']}/{e2e['trials']} ({e2e['success_rate_pct']:.0f}%)"),
        ("E2E Total (mean)", f"{e2e['total_e2e_ms']['mean']:.1f} ms"),
        ("Clip Encode (mean)", f"{e2e['clip_encode_ms']['mean']:.1f} ms"),
    ]
    ry = 224
    for lbl, val in rows:
        draw.rounded_rectangle([920, ry, 1498, ry + 46], radius=8, fill=(17, 26, 42), outline=(36, 52, 78), width=1)
        draw.text((936, ry + 12), lbl, fill=(226, 232, 240), font=f_lbl)
        draw.text((1280, ry + 12), val, fill=(0, 229, 255), font=f_val)
        ry += 54

    img.save(ASSETS / "benchmark-comparison.png", format="PNG")


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    v3 = json.loads(V3_JSON.read_text(encoding="utf-8"))
    make_hero(v3)
    make_architecture()
    make_benchmarks(v3)
    print("Regenerated v3.1.1 Sentinel Hardened PNG assets.")


if __name__ == "__main__":
    main()
