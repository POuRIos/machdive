"""Generates device-agnostic dark aerospace PNG assets for MachDive v3.2.7 (First Baseline - Beta)."""

from __future__ import annotations

import json
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
GATE_JSON = ROOT / "benchmarks" / "results" / "v3.2.7-release-gate-benchmark.json"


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


def draw_pill(
    draw: ImageDraw.ImageDraw,
    x: int,
    y: int,
    text: str,
    border: tuple[int, int, int],
    font: ImageFont.ImageFont,
) -> int:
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
    f_sub = load_font(27)
    f_mono = load_font(19, bold=True, mono=True)
    f_pill = load_font(17, bold=True)
    f_val = load_font(38, bold=True, mono=True)
    f_lbl = load_font(16)

    draw.text(
        (88, 70),
        "MACHDIVE v3.2.7 (FIRST BASELINE - BETA)  *  TRUST-GAP HARDENING & 3-RUN VARIANCE GATE",
        fill=(0, 229, 255),
        font=f_mono,
    )
    draw.text((84, 114), "MachDive 3.2.7", fill=(248, 250, 252), font=f_title)
    draw.text(
        (88, 212),
        "Canonical v2 approval fingerprints, terminal revoke, durable in-flight idempotency,",
        fill=(148, 163, 184),
        font=f_sub,
    )
    draw.text(
        (88, 250),
        "atomic owner-only keys, WH_KEYBOARD_LL focus guard & 44/44 verified 3-run gate.",
        fill=(148, 163, 184),
        font=f_sub,
    )

    px = 88
    for label, col in [
        ("Windows Beta", (16, 185, 129)),
        ("44/44 Gate (3x200s)", (0, 229, 255)),
        ("SHA-256 + Ed25519", (56, 189, 248)),
        ("HUD Physical Approval", (244, 63, 94)),
        ("Nonce IPC + Whoami", (168, 85, 247)),
        ("12 MCP Tools", (245, 158, 11)),
    ]:
        px = draw_pill(draw, px, 324, label, col, f_pill)

    cmp_data = gate["comparison"]
    sust = gate["candidate"]["sustained"]
    real_c = cmp_data["H_real_agent_cycle_ms"]
    ttfa_c = cmp_data["A_ttfa_bridge_ms"]

    cards = [
        (
            f"{real_c['candidate_p50_ms']:.3f} ms",
            f"Real Agent Cycle ({real_c['speedup_x']:.2f}x vs v3.2.6)",
            (16, 185, 129),
        ),
        (
            f"{ttfa_c['candidate_p50_ms']:.3f} ms",
            "Local Bridge TTFA (no LLM/net)",
            (0, 229, 255),
        ),
        (
            f"{sust['observe_throughput_per_sec']:.1f}/s",
            "Observe Throughput (3x200s)",
            (56, 189, 248),
        ),
        (
            f"{sust['errors']}",
            "Sustained Errors (600s agg)",
            (245, 158, 11),
        ),
    ]
    cw, gap, start_x, cy = 336, 24, 88, 434
    for i, (val, lbl, col) in enumerate(cards):
        cx = start_x + i * (cw + gap)
        draw.rounded_rectangle([cx, cy, cx + cw, cy + 132], radius=14, fill=(13, 20, 33), outline=(30, 44, 68), width=2)
        draw.rectangle([cx + 20, cy + 16, cx + 64, cy + 20], fill=col)
        draw.text((cx + 20, cy + 32), val, fill=col, font=f_val)
        draw.text((cx + 20, cy + 88), lbl, fill=(148, 163, 184), font=f_lbl)

    draw.text(
        (88, 592),
        "Internal review only; no independent external audit  |  Unsigned binaries (SHA-256 + GitHub SLSA provenance)",
        fill=(100, 116, 139),
        font=f_lbl,
    )
    img.save(ASSETS / "hero-banner.png", format="PNG")


def make_architecture() -> None:
    w, h = 1600, 740
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    f_hdr = load_font(35, bold=True)
    f_sub = load_font(19)
    f_t = load_font(22, bold=True)
    f_b = load_font(16)
    f_mono = load_font(15, bold=True, mono=True)

    draw.text((72, 42), "MachDive v3.2.7 (First Baseline) Architecture", fill=(248, 250, 252), font=f_hdr)
    draw.text(
        (72, 90),
        "Lazy WGC -> Atomic privacy epoch (32 KiB cap) -> Pinned HWND/PID/start_time gate -> Signed KeyAnnounce WAL -> Nonce IPC",
        fill=(148, 163, 184),
        font=f_sub,
    )

    top = [
        (
            72,
            160,
            330,
            210,
            "1. Lazy WGC Capture",
            "Starts idle (0% GPU)\nLive GetMonitorInfoW origin\nGetDpiForMonitor scaling\nDXGI/GDI fallback chain",
            (0, 229, 255),
        ),
        (
            452,
            160,
            330,
            210,
            "2. Privacy & 32 KiB Stream",
            "Fail-closed EnumWindows()\npolicy_epoch final check\n32 KiB SO_SNDBUF + 1 chunk\n8-core DRI/RST JPEG pool",
            (56, 189, 248),
        ),
        (
            832,
            160,
            330,
            210,
            "3. Idempotent Signed WAL",
            "Executing fsync -> 409 unk\nKeyAnnounce + rotation sig\nAsync tombstone writer\nCreateFileW owner-only key",
            (244, 63, 94),
        ),
        (
            1212,
            160,
            316,
            210,
            "4. Nonce IPC + /ws/live v2",
            "Random 128-bit nonce pipe\nPID/SID/exe/start_time auth\nRequired MCP idemp. keys\n12 strict MCP tools",
            (168, 85, 247),
        ),
    ]
    for nx, ny, nw, nh, title, body, col in top:
        draw.rounded_rectangle([nx, ny, nx + nw, ny + nh], radius=14, fill=(13, 20, 33), outline=col, width=2)
        draw.text((nx + 20, ny + 18), title, fill=col, font=f_t)
        draw.multiline_text((nx + 20, ny + 62), body, fill=(203, 213, 225), font=f_b, spacing=9)
    for ax in [406, 786, 1166]:
        draw.line([(ax, 265), (ax + 42, 265)], fill=(0, 229, 255), width=3)
        draw.polygon([(ax + 42, 265), (ax + 30, 257), (ax + 30, 273)], fill=(0, 229, 255))

    bottom = [
        (
            72,
            440,
            460,
            220,
            "Sessions & Approval v2",
            "Active / Rotating / Revoked FSM\nIn-lock rotate re-authentication\nmachdive/approval/v2 canonical hash\nSingle HUD-bound registration site",
            (245, 158, 11),
        ),
        (
            572,
            440,
            460,
            220,
            "Voice Layer & Health",
            "Experimental, provider-agnostic\nOpenAI GA & Gemini Live GA WS\nBounded 64-chunk output queue\nLive BridgeHealth & /voice/health",
            (16, 185, 129),
        ),
        (
            1072,
            440,
            456,
            220,
            "Input & Pointer Guard",
            "WH_KEYBOARD_LL mismatch swallow\nPinned HWND + PID + start_time\nPointer target & clipboard guards\nUnconditional release_all_held()",
            (0, 229, 255),
        ),
    ]
    for nx, ny, nw, nh, title, body, col in bottom:
        draw.rounded_rectangle([nx, ny, nx + nw, ny + nh], radius=14, fill=(13, 20, 33), outline=col, width=2)
        draw.text((nx + 22, ny + 20), title, fill=col, font=f_t)
        draw.multiline_text((nx + 22, ny + 64), body, fill=(203, 213, 225), font=f_b, spacing=9)

    draw.text(
        (72, 688),
        "IPC: \\\\.\\pipe\\machdive-<port>-<nonce>  |  WINDOWS BETA (UNSIGNED, SHA-256 + SLSA)  |  LINUX/MACOS EXPERIMENTAL",
        fill=(100, 116, 139),
        font=f_mono,
    )
    img.save(ASSETS / "architecture-diagram.png", format="PNG")


def make_benchmarks(gate: dict) -> None:
    w, h = 1600, 740
    img = draw_gradient_bg(w, h)
    draw = ImageDraw.Draw(img)
    f_hdr = load_font(33, bold=True)
    f_sub = load_font(18)
    f_sec = load_font(21, bold=True)
    f_lbl = load_font(16)
    f_col = load_font(13, bold=True, mono=True)
    f_val = load_font(15, bold=True, mono=True)
    f_foot = load_font(14, mono=True)

    manifest = gate["manifest"]
    cmp_data = gate["comparison"]
    base_s = gate["baseline"]["sustained"]
    cand_s = gate["candidate"]["sustained"]
    gs = gate["gate_summary"]

    draw.text(
        (72, 34),
        "MachDive v3.2.7 vs v3.2.6 Paired 3-Run A/B Release Gate (3 x 200s = 600s)",
        fill=(248, 250, 252),
        font=f_hdr,
    )
    draw.text(
        (72, 80),
        "Variance-derived regression gate + absolute p99/ceiling/memory budgets - all 5 security layers enabled",
        fill=(148, 163, 184),
        font=f_sub,
    )

    # Left panel: 3-Run Latency Comparison table
    draw.rounded_rectangle([72, 128, 912, 668], radius=14, fill=(13, 20, 33), outline=(30, 44, 68), width=2)
    draw.text((98, 150), "3-Run Latency Comparison (v3.2.6 -> v3.2.7 med, p99)", fill=(0, 229, 255), font=f_sec)

    # Column headers
    draw.text((98, 190), "METRIC", fill=(100, 116, 139), font=f_col)
    draw.text((435, 190), "v3.2.6 -> v3.2.7", fill=(100, 116, 139), font=f_col)
    draw.text((692, 190), "p99", fill=(100, 116, 139), font=f_col)
    draw.text((818, 190), "GATE", fill=(100, 116, 139), font=f_col)

    latency_rows = [
        ("Real Agent Cycle (2.89x)", "H_real_agent_cycle_ms", True),
        ("E2E Request->Action (E)", "E_e2e_request_to_action_ms", False),
        ("Observe->Decision (D)", "D_observe_to_decision_ms", False),
        ("Stream Encode (G)", "G_stream_encode_ms", False),
        ("Frame Age (G)", "G_frame_age_ms", False),
        ("Tool Round-Trip (C)", "C_tool_round_trip_ms", False),
        ("Bridge TTFA (A, local only)", "A_ttfa_bridge_ms", False),
        ("Tool Dispatch Start (B)", "B_tool_dispatch_start_ms", False),
        ("Barge-In Stop (F)", "F_barge_in_stop_ms", False),
    ]
    ry = 216
    for label, key, highlight in latency_rows:
        m = cmp_data[key]
        b_p50 = m["baseline_p50_ms"]
        c_p50 = m["candidate_p50_ms"]
        c_p99 = m["candidate_p99_ms"]
        ok = m["meets_regression_gate"]
        bg = (14, 34, 38) if highlight else (17, 26, 42)
        bd = (16, 185, 129) if highlight else (36, 52, 78)
        draw.rounded_rectangle([94, ry, 890, ry + 41], radius=8, fill=bg, outline=bd, width=1)
        draw.text((108, ry + 11), label, fill=(248, 250, 252) if highlight else (226, 232, 240), font=f_lbl)
        val_txt = f"{b_p50:.3f} -> {c_p50:.3f} ms"
        draw.text((435, ry + 12), val_txt, fill=(16, 185, 129) if highlight else (0, 229, 255), font=f_val)
        draw.text((682, ry + 12), f"{c_p99:.3f} ms", fill=(203, 213, 225), font=f_val)
        pill_col = (16, 185, 129) if ok else (244, 63, 94)
        pill_txt = "PASS" if ok else "FAIL"
        draw.rounded_rectangle([806, ry + 9, 874, ry + 32], radius=10, fill=(12, 28, 30), outline=pill_col, width=1)
        draw.text((822, ry + 12), pill_txt, fill=pill_col, font=f_col)
        ry += 48

    # Right panel: 600s Aggregate Reliability
    draw.rounded_rectangle([936, 128, 1528, 668], radius=14, fill=(13, 20, 33), outline=(30, 44, 68), width=2)
    draw.text((962, 150), "600s Aggregate Reliability (3 x 200s / side)", fill=(16, 185, 129), font=f_sec)

    base_lag_p99 = gate["baseline"]["metrics"]["H_loop_lag_ms"]["p99"]
    cand_lag_p99 = gate["candidate"]["metrics"]["H_loop_lag_ms"]["p99"]
    rel_rows = [
        ("Observe Throughput", f"{base_s['observe_throughput_per_sec']:.1f} -> {cand_s['observe_throughput_per_sec']:.1f}/s"),
        ("Real Agent Cycles", f"{base_s['real_agent_cycles']:,} -> {cand_s['real_agent_cycles']:,}"),
        ("Errors (600s agg)", f"{base_s['errors']} -> {cand_s['errors']}"),
        ("Dropped Frames", f"{base_s['dropped_frames']} -> {cand_s['dropped_frames']}"),
        ("Peak Audio Queue", f"{base_s['peak_audio_queue_depth']} -> {cand_s['peak_audio_queue_depth']}"),
        ("Loop Lag p99", f"{base_lag_p99:.2f} -> {cand_lag_p99:.2f} ms"),
        ("Streamed FPS (60Hz)", f"{base_s['streamed_fps']:.2f} -> {cand_s['streamed_fps']:.2f}"),
        ("Peak RSS (<=768 MB)", f"{base_s['peak_rss_mb']:.1f} -> {cand_s['peak_rss_mb']:.1f} MB"),
    ]
    sy = 216
    for lbl, val in rel_rows:
        draw.rounded_rectangle([960, sy, 1504, sy + 46], radius=8, fill=(17, 26, 42), outline=(36, 52, 78), width=1)
        draw.text((976, sy + 13), lbl, fill=(226, 232, 240), font=f_lbl)
        draw.text((1262, sy + 14), val, fill=(0, 229, 255), font=f_val)
        sy += 54

    short_sha = manifest["code_tree_sha256"][:16]
    draw.text(
        (72, 690),
        f"Self-measured on maintainer Windows host (not an independent audit)  |  {gs['required_checks_passed']}/{gs['required_checks_total']} checks PASS  |  code_tree_sha256: {short_sha}",
        fill=(100, 116, 139),
        font=f_foot,
    )
    img.save(ASSETS / "benchmark-comparison.png", format="PNG")


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    gate = json.loads(GATE_JSON.read_text(encoding="utf-8"))
    make_hero(gate)
    make_architecture()
    make_benchmarks(gate)
    print("Regenerated v3.2.7 (First Baseline) PNG assets.")


if __name__ == "__main__":
    main()
