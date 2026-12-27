"""Generates device-agnostic dark aerospace PNG assets for MachDive v3.2.4 (Sentinel Velocity)."""

from __future__ import annotations

import json
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
V3_JSON = ROOT / "benchmarks" / "results" / "windows-live-benchmark.json"
GATE_JSON = ROOT / "benchmarks" / "results" / "v3.2.4-release-gate-benchmark.json"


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


def make_hero(gate: dict) -> None:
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

    draw.text((88, 70), "MACHDIVE v3.2.4 SENTINEL VELOCITY  •  PRIVACY STREAM CLOSED & MECHANICAL RELEASE GATE", fill=(0, 229, 255), font=f_mono)
    draw.text((84, 114), "MachDive 3.2.4", fill=(248, 250, 252), font=f_title)
    draw.text((88, 212), "Fail-closed /ws/live & /stream/mjpeg, zeroized caches, owner-only IPC,", fill=(148, 163, 184), font=f_sub)
    draw.text((88, 252), "8-core DRI/RST JPEG & code-tree-bound 600s verified release gate.", fill=(148, 163, 184), font=f_sub)

    px = 88
    for label, col in [
        ("Privacy Stream Closed", (16, 185, 129)),
        ("29/29 Gate Enforced", (0, 229, 255)),
        ("8-Core Parallel JPEG", (56, 189, 248)),
        ("Idempotent WAL", (244, 63, 94)),
        ("Experimental Voice", (168, 85, 247)),
        ("12 MCP Tools", (245, 158, 11)),
    ]:
        px = draw_pill(draw, px, 326, label, col, f_pill)

    cmp_data = gate["comparison"]
    sust = gate["candidate"]["sustained"]
    base_sust = gate["baseline"]["sustained"]
    throughput_x = sust["agent_cycles_per_sec"] / max(base_sust["agent_cycles_per_sec"], 1e-9)

    cards = [
        (f"{cmp_data['A_ttfa_bridge_ms']['speedup_x']:.2f}x", f"TTFA Bridge ({cmp_data['A_ttfa_bridge_ms']['candidate_p50_ms']:.2f} ms)", (0, 229, 255)),
        (f"{cmp_data['C_tool_round_trip_ms']['speedup_x']:.2f}x", f"Tool Round-Trip ({cmp_data['C_tool_round_trip_ms']['candidate_p50_ms']:.2f} ms)", (16, 185, 129)),
        (f"{throughput_x:.2f}x", "Agent Throughput (600s)", (56, 189, 248)),
        (f"{sust['errors']}", "Sustained Errors (600s)", (245, 158, 11)),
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

    draw.text((72, 42), "MachDive v3.2.4 Sentinel Velocity Architecture", fill=(248, 250, 252), font=f_hdr)
    draw.text((72, 90), "Lazy WGC -> Atomic privacy epoch -> 8-core DRI/RST JPEG -> Owner-only IPC -> Idempotent WAL & Real Voice I/O", fill=(148, 163, 184), font=f_sub)

    top = [
        (72, 160, 330, 210, "1. Lazy WGC Capture", "Starts idle (0% GPU)\nLive GetMonitorInfoW origin\nGetDpiForMonitor scaling\nDXGI/GDI fallback chain", (0, 229, 255)),
        (452, 160, 330, 210, "2. Parallel Privacy/JPEG", "Fail-closed EnumWindows()\npolicy_epoch stress-tested\n8-core DRI/RST StripPool\nFused BGRA Foveal (0 diff)", (56, 189, 248)),
        (832, 160, 330, 210, "3. Idempotent WAL", "INTENT -> COMMIT|FAILED\ncall_id -> idempotency_key\nGET /tx/status lifecycle\n503 on finalization fail", (244, 63, 94)),
        (1212, 160, 316, 210, "4. IPC + /ws/live v2", "Named Pipe SDDL / 0600 sock\nSame Axum RBAC/WAL stack\nping/set_fps + strict 1003/8\n12 MCP tools (stdio+HTTP)", (168, 85, 247)),
    ]
    for nx, ny, nw, nh, title, body, col in top:
        draw.rounded_rectangle([nx, ny, nx + nw, ny + nh], radius=14, fill=(13, 20, 33), outline=col, width=2)
        draw.text((nx + 20, ny + 18), title, fill=col, font=f_t)
        draw.multiline_text((nx + 20, ny + 62), body, fill=(203, 213, 225), font=f_b, spacing=8)
    for ax in [406, 786, 1166]:
        draw.line([(ax, 265), (ax + 42, 265)], fill=(0, 229, 255), width=3)
        draw.polygon([(ax + 42, 265), (ax + 30, 257), (ax + 30, 273)], fill=(0, 229, 255))

    bottom = [
        (72, 440, 460, 220, "Atomic Sessions & Approvals", "Persist-before-commit refresh\n7 fault-injection modes\nAdmin token NEVER on disk\n100% untruncated previews", (245, 158, 11)),
        (572, 440, 460, 220, "Real Voice I/O & Health", "WinMM waveOut (<10ms reset)\nBounded 64-chunk output queue\nAsyncToolDispatcher + backoff\nBridgeHealth & /voice/health", (16, 185, 129)),
        (1072, 440, 456, 220, "Hardware Hooks & Reflex", "WH_KEYBOARD_LL / WH_MOUSE_LL\nChecked SendInput (UIPI)\nFail-closed OpenInputDesktop\nSingle-shot safe reflexes", (0, 229, 255)),
    ]
    for nx, ny, nw, nh, title, body, col in bottom:
        draw.rounded_rectangle([nx, ny, nx + nw, ny + nh], radius=14, fill=(13, 20, 33), outline=col, width=2)
        draw.text((nx + 22, ny + 20), title, fill=col, font=f_t)
        draw.multiline_text((nx + 22, ny + 64), body, fill=(203, 213, 225), font=f_b, spacing=8)

    draw.text((72, 688), "IPC: \\\\.\\pipe\\machdive-17420 | TCP: 127.0.0.1:17420 | WINDOWS PROD 60 FPS | LINUX/MACOS EXPERIMENTAL", fill=(100, 116, 139), font=f_mono)
    img.save(ASSETS / "architecture-diagram.png", format="PNG")


def make_benchmarks(gate: dict) -> None:
    w, h = 1600, 740
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    f_hdr = load_font(34, bold=True)
    f_sub = load_font(19)
    f_sec = load_font(23, bold=True)
    f_lbl = load_font(18)
    f_val = load_font(17, bold=True, mono=True)

    draw.text((72, 38), "MachDive v3.2.4 vs v3.2.1 Paired A/B Release Gate (N = 35 + 600s)", fill=(248, 250, 252), font=f_hdr)
    draw.text((72, 84), "Identical host & workload with ALL RBAC, privacy redaction, hardware hooks & strict schemas enabled", fill=(148, 163, 184), font=f_sub)

    draw.rounded_rectangle([72, 140, 860, 670], radius=14, fill=(13, 20, 33), outline=(30, 44, 68), width=2)
    draw.text((100, 166), "Speedup Over v3.2.1 (p50, 4.0x Release Gate)", fill=(0, 229, 255), font=f_sec)

    cmp_data = gate["comparison"]
    base_s = gate["baseline"]["sustained"]
    cand_s = gate["candidate"]["sustained"]
    agent_x = cand_s["agent_cycles_per_sec"] / max(base_s["agent_cycles_per_sec"], 1e-9)

    bars = [
        ("Barge-In Stop (F)", cmp_data["F_barge_in_stop_ms"]["speedup_x"], (16, 185, 129)),
        ("Tool Dispatch Start (B)", cmp_data["B_tool_dispatch_start_ms"]["speedup_x"], (0, 229, 255)),
        ("TTFA Bridge (A)", cmp_data["A_ttfa_bridge_ms"]["speedup_x"], (56, 189, 248)),
        ("Tool Round-Trip (C)", cmp_data["C_tool_round_trip_ms"]["speedup_x"], (168, 85, 247)),
        ("Agent Throughput (600s)", agent_x, (245, 158, 11)),
        ("Stream Encode (G)", cmp_data["G_stream_encode_ms"]["speedup_x"], (0, 229, 255)),
        ("Observe->Decision (D)", cmp_data["D_observe_to_decision_ms"]["speedup_x"], (16, 185, 129)),
        ("E2E Req->Action (E)", cmp_data["E_e2e_request_to_action_ms"]["speedup_x"], (56, 189, 248)),
        ("Frame Age (G)", cmp_data["G_frame_age_ms"]["speedup_x"], (244, 63, 94)),
    ]
    # Use log-scaled visual width so 4.67x and 141x are both readable
    import math
    max_log = math.log10(max(v for _, v, _ in bars) + 1.0)
    by = 212
    for name, val, col in bars:
        draw.text((100, by), name, fill=(226, 232, 240), font=f_lbl)
        bw = max(24, int((math.log10(val + 1.0) / max_log) * 440))
        draw.rounded_rectangle([100, by + 24, 100 + bw, by + 43], radius=4, fill=col)
        draw.text((112 + bw, by + 23), f"{val:.2f}x", fill=(248, 250, 252), font=f_val)
        by += 49

    draw.rounded_rectangle([892, 140, 1528, 670], radius=14, fill=(13, 20, 33), outline=(30, 44, 68), width=2)
    draw.text((920, 166), "600s Sustained Reliability & Resources", fill=(16, 185, 129), font=f_sec)

    base_lag_p99 = gate["baseline"]["metrics"]["H_loop_lag_ms"]["p99"]
    cand_lag_p99 = gate["candidate"]["metrics"]["H_loop_lag_ms"]["p99"]
    rows = [
        ("Agent Cycles/sec", f"{base_s['agent_cycles_per_sec']:.1f} -> {cand_s['agent_cycles_per_sec']:.1f}"),
        ("Errors (600s)", f"{base_s['errors']:,} -> {cand_s['errors']}"),
        ("Dropped Frames", f"{base_s['dropped_frames']} -> {cand_s['dropped_frames']}"),
        ("Peak Audio Queue", f"{base_s['peak_audio_queue_depth']:,} -> {cand_s['peak_audio_queue_depth']}"),
        ("Loop Lag p99", f"{base_lag_p99:.2f} -> {cand_lag_p99:.2f} ms"),
        ("Streamed FPS (60Hz cap)", f"{base_s['streamed_fps']:.1f} -> {cand_s['streamed_fps']:.1f}"),
        ("CPU (1-core equiv)", f"{base_s['cpu_pct_single_core_equiv']:.1f}% -> {cand_s['cpu_pct_single_core_equiv']:.1f}%"),
        ("RSS End (bounded)", f"{base_s['rss_after_mb']:.0f} -> {cand_s['rss_after_mb']:.0f} MB"),
    ]
    ry = 224
    for lbl, val in rows:
        draw.rounded_rectangle([920, ry, 1498, ry + 46], radius=8, fill=(17, 26, 42), outline=(36, 52, 78), width=1)
        draw.text((936, ry + 12), lbl, fill=(226, 232, 240), font=f_lbl)
        draw.text((1242, ry + 12), val, fill=(0, 229, 255), font=f_val)
        ry += 54

    img.save(ASSETS / "benchmark-comparison.png", format="PNG")


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    gate = json.loads(GATE_JSON.read_text(encoding="utf-8"))
    make_hero(gate)
    make_architecture()
    make_benchmarks(gate)
    print("Regenerated v3.2.4 Sentinel Velocity PNG assets.")


if __name__ == "__main__":
    main()
