"""Live Windows benchmark suite for MachDive v2.0 (HyperLive) vs v1.0.0 vs agent-desktop."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from machdive import MachDiveClient, find_native_binary  # noqa: E402


def find_agent_desktop_bin() -> str | None:
    appdata = os.environ.get("APPDATA", "")
    candidate = Path(appdata) / "npm" / "node_modules" / "agent-desktop" / "bin" / "agent-desktop-win32-x64.exe"
    if candidate.is_file():
        return str(candidate)
    return shutil.which("agent-desktop")


def percentile(vals: List[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 3)


async def measure_ws_live_video(ws_url: str, duration_s: float = 2.0) -> Dict[str, Any]:
    import websockets

    frames = 0
    telemetry_msgs = 0
    total_bytes = 0
    t0 = time.perf_counter()
    async with websockets.connect(ws_url, max_size=8 * 1024 * 1024) as ws:
        # Actively induce subtle motion via cursor move in background? Or read live desktop stream
        while (time.perf_counter() - t0) < duration_s:
            try:
                msg = await asyncio.wait_for(ws.recv(), timeout=0.3)
            except asyncio.TimeoutError:
                continue
            if isinstance(msg, bytes):
                frames += 1
                total_bytes += len(msg)
            else:
                telemetry_msgs += 1
    elapsed = max(0.001, time.perf_counter() - t0)
    return {
        "duration_s": round(elapsed, 2),
        "binary_video_frames": frames,
        "telemetry_messages": telemetry_msgs,
        "streamed_fps": round(frames / elapsed, 2),
        "avg_frame_bytes": int(total_bytes / frames) if frames else 0,
    }


def main() -> int:
    native_bin = find_native_binary()
    if not native_bin:
        raise RuntimeError("Native machdive binary not found. Build release first.")

    ad_bin = find_agent_desktop_bin()
    results: Dict[str, Any] = {
        "version": "2.0.0",
        "platform": sys.platform,
        "native_binary": str(native_bin),
        "agent_desktop_binary": ad_bin,
        "suites": {},
    }

    # 1. Native Rust 60-frame GPU capture + 16x16 tile diff microbenchmark
    bench_proc = subprocess.run(
        [str(native_bin), "bench", "--frames", "60"],
        capture_output=True,
        text=True,
        check=True,
    )
    native_bench = json.loads(bench_proc.stdout)
    results["suites"]["native_capture_60frames"] = native_bench

    # Start persistent HyperLive v2.0 daemon at 60 FPS
    client = MachDiveClient(port=17420, fps=60)
    client.ensure_running()
    time.sleep(0.5)  # allow WGC pool + background frame cache to warm up

    try:
        # Suite A: Warm Keep-Alive Pre-Encoded Cache Observation Latency
        tel_lat: List[float] = []
        fov_lat: List[float] = []
        delta_lat: List[float] = []
        full_jpg_lat: List[float] = []
        fov_bytes: List[int] = []
        delta_bytes: List[int] = []
        full_jpg_bytes: List[int] = []
        cache_hits = 0

        for _ in range(30):
            t0 = time.perf_counter()
            client.observe(mode="telemetry_only")
            tel_lat.append((time.perf_counter() - t0) * 1000.0)

            t0 = time.perf_counter()
            obs_f = client.observe(mode="foveal", scale=0.55, quality=78)
            fov_lat.append((time.perf_counter() - t0) * 1000.0)
            fov_bytes.append(int(obs_f["payload_bytes"]))
            if obs_f.get("cache_hit"):
                cache_hits += 1

            t0 = time.perf_counter()
            obs_d = client.observe(mode="delta_patch", quality=78)
            delta_lat.append((time.perf_counter() - t0) * 1000.0)
            delta_bytes.append(int(obs_d["payload_bytes"]))

        for _ in range(5):
            t0 = time.perf_counter()
            obs_full = client.observe(mode="full", scale=1.0, quality=85)
            full_jpg_lat.append((time.perf_counter() - t0) * 1000.0)
            full_jpg_bytes.append(int(obs_full["payload_bytes"]))

        pil_lat: List[float] = []
        try:
            from PIL import ImageGrab

            for _ in range(5):
                t0 = time.perf_counter()
                img = ImageGrab.grab()
                _ = img.size
                pil_lat.append((time.perf_counter() - t0) * 1000.0)
        except Exception:
            pass

        ad_shot_lat: List[float] = []
        ad_shot_bytes: List[int] = []
        if ad_bin:
            with tempfile.TemporaryDirectory() as td:
                for i in range(5):
                    out_png = Path(td) / f"ad_{i}.png"
                    t0 = time.perf_counter()
                    subprocess.run([ad_bin, "screenshot", "--screen", "0", str(out_png)], capture_output=True, check=True)
                    ad_shot_lat.append((time.perf_counter() - t0) * 1000.0)
                    ad_shot_bytes.append(out_png.stat().st_size)

        results["suites"]["capture_and_observe"] = {
            "machdive_telemetry_ms_mean": round(statistics.mean(tel_lat), 3),
            "machdive_telemetry_ms_p95": percentile(tel_lat, 95),
            "machdive_foveal_ms_mean": round(statistics.mean(fov_lat), 3),
            "machdive_foveal_ms_p95": percentile(fov_lat, 95),
            "machdive_foveal_cache_hits": cache_hits,
            "machdive_delta_patch_ms_mean": round(statistics.mean(delta_lat), 3),
            "machdive_delta_patch_ms_p95": percentile(delta_lat, 95),
            "machdive_delta_patch_bytes_mean": int(statistics.mean(delta_bytes)),
            "machdive_full_jpeg_ms_mean": round(statistics.mean(full_jpg_lat), 3),
            "pil_imagegrab_ms_mean": round(statistics.mean(pil_lat), 3) if pil_lat else None,
            "agent_desktop_screenshot_ms_mean": round(statistics.mean(ad_shot_lat), 3) if ad_shot_lat else None,
            "agent_desktop_screenshot_bytes_mean": int(statistics.mean(ad_shot_bytes)) if ad_shot_bytes else None,
            "machdive_foveal_bytes_mean": int(statistics.mean(fov_bytes)),
            "machdive_full_jpeg_bytes_mean": int(statistics.mean(full_jpg_bytes)),
        }

        # Suite B: Dispatch Overhead (Keep-Alive TCP_NODELAY + WindowCache vs Cold CLI)
        md_status_lat: List[float] = []
        md_win_lat: List[float] = []
        md_ev_lat: List[float] = []
        for _ in range(30):
            t0 = time.perf_counter()
            client.status()
            md_status_lat.append((time.perf_counter() - t0) * 1000.0)

            t0 = time.perf_counter()
            client.windows()
            md_win_lat.append((time.perf_counter() - t0) * 1000.0)

            t0 = time.perf_counter()
            client.events(since_id=0, limit=10)
            md_ev_lat.append((time.perf_counter() - t0) * 1000.0)

        ad_status_lat: List[float] = []
        ad_win_lat: List[float] = []
        if ad_bin:
            for _ in range(5):
                t0 = time.perf_counter()
                subprocess.run([ad_bin, "status"], capture_output=True, check=True)
                ad_status_lat.append((time.perf_counter() - t0) * 1000.0)

                t0 = time.perf_counter()
                subprocess.run([ad_bin, "list-windows"], capture_output=True, check=True)
                ad_win_lat.append((time.perf_counter() - t0) * 1000.0)

        results["suites"]["dispatch_overhead"] = {
            "machdive_status_ms_mean": round(statistics.mean(md_status_lat), 3),
            "machdive_windows_ms_mean": round(statistics.mean(md_win_lat), 3),
            "machdive_events_ms_mean": round(statistics.mean(md_ev_lat), 3),
            "agent_desktop_status_ms_mean": round(statistics.mean(ad_status_lat), 3) if ad_status_lat else None,
            "agent_desktop_windows_ms_mean": round(statistics.mean(ad_win_lat), 3) if ad_win_lat else None,
        }

        # Suite C: Payload & Vision-Token Reduction
        delta_b = int(statistics.mean(delta_bytes))
        foveal_b = int(statistics.mean(fov_bytes))
        baseline_b = int(statistics.mean(ad_shot_bytes)) if ad_shot_bytes else int(statistics.mean(full_jpg_bytes))
        results["suites"]["payload_compression"] = {
            "delta_patch_bytes": delta_b,
            "foveal_bytes": foveal_b,
            "baseline_screenshot_bytes": baseline_b,
            "foveal_reduction_percent": round((1.0 - (foveal_b / max(1, baseline_b))) * 100.0, 2),
            "delta_patch_reduction_percent": round((1.0 - (delta_b / max(1, baseline_b))) * 100.0, 2),
        }

        # Suite D: True Live Binary Video WebSocket Stream Throughput
        ws_url = client.ws_live_url(frames=True, fps=60, mode="stream")
        stop_jiggle = threading.Event()

        def jiggle_cursor() -> None:
            # Tiny 12px cursor motion ensures WGC compositor produces live frames continuously
            x = 400
            while not stop_jiggle.is_set():
                x = 412 if x == 400 else 400
                try:
                    c2 = MachDiveClient(port=17420, auto_start=False)
                    c2.act([{"op": "move", "x": x, "y": 400}], settle_after=False, return_observation=False)
                except Exception:
                    break
                time.sleep(0.02)

        jt = threading.Thread(target=jiggle_cursor, daemon=True)
        jt.start()
        try:
            ws_stats = asyncio.run(measure_ws_live_video(ws_url, duration_s=1.8))
        finally:
            stop_jiggle.set()
            jt.join(timeout=1.0)
        results["suites"]["ws_live_video"] = ws_stats

        # Suite E: Closed-Loop Visual Reflex + Fast 540p NVENC MP4 Micro-Clip E2E
        t_e2e = time.perf_counter()
        with tempfile.TemporaryDirectory() as td:
            clip_path = str(Path(td) / "e2e_v2.mp4")

            # Launch Notepad in background thread right after arming reflex
            def spawn_notepad() -> None:
                time.sleep(0.15)
                subprocess.Popen(["notepad.exe"])

            st = threading.Thread(target=spawn_notepad, daemon=True)
            st.start()
            reflex_res = client.reflex(
                trigger={"kind": "window_appear", "app": "Notepad"},
                then_steps=[
                    {"op": "focus", "app": "Notepad"},
                    {"op": "paste", "text": "MachDive v2.0 HyperLive Reflex Verification", "enter": True},
                ],
                timeout_ms=4000,
                return_observation=False,
            )
            st.join(timeout=1.0)
            clip_res = client.clip(seconds=1.2, fps=30, out_path=clip_path)

            # Clean close without save prompt
            client.act(
                steps=[
                    {"op": "focus", "app": "Notepad"},
                    {"op": "press", "combo": "ctrl+a"},
                    {"op": "press", "combo": "backspace"},
                    {"op": "sleep", "ms": 30},
                    {"op": "close_window", "app": "Notepad"},
                ],
                settle_after=False,
                return_observation=False,
            )
            e2e_ms = round((time.perf_counter() - t_e2e) * 1000.0, 2)

            ffprobe_ok = False
            if Path(clip_path).is_file():
                pr = subprocess.run(
                    ["ffprobe", "-v", "error", "-show_entries", "format=duration,size", "-of", "json", clip_path],
                    capture_output=True,
                    text=True,
                )
                ffprobe_ok = pr.returncode == 0

            results["suites"]["e2e_live_workflow"] = {
                "total_e2e_ms": e2e_ms,
                "reflex_triggered": reflex_res["triggered"],
                "reflex_wait_ms": round(reflex_res.get("wait_ms", 0.0), 2),
                "reflex_reaction_ms": round(reflex_res.get("reaction_ms", 0.0), 2),
                "clip_ok": clip_res["ok"],
                "clip_encoder": clip_res.get("encoder"),
                "clip_bytes": clip_res.get("bytes"),
                "clip_encode_ms": round(clip_res.get("encode_ms", 0.0), 2),
                "ffprobe_verified": ffprobe_ok,
            }

    finally:
        client.stop()

    out_dir = ROOT / "benchmarks" / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "windows-live-benchmark.json"
    json_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
