"""Honest, reproducible Windows benchmark suite for MachDive v2.1.0.

Reports full hardware/OS/encoder environment metadata and separates:
- Native capture latency (WGC GPU pool)
- Processing latency (ingress privacy redaction + 16x16 tile diff)
- Cached RAM read latency (pre-encoded matching request)
- Fresh on-demand JPEG encode latency (cache bypassed)
- Live binary WebSocket video throughput, frame_age_ms, and dropped_frames
- End-to-end live Notepad reflex + H.264 clip encode (with exact output resolution)
"""

from __future__ import annotations

import asyncio
import json
import os
import platform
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


def stats_summary(vals: List[float]) -> Dict[str, float]:
    if not vals:
        return {"mean": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0}
    return {
        "mean": round(statistics.mean(vals), 3),
        "p50": percentile(vals, 50),
        "p95": percentile(vals, 95),
        "p99": percentile(vals, 99),
    }


def collect_environment_manifest() -> Dict[str, Any]:
    env: Dict[str, Any] = {
        "os": platform.platform(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "jpeg_cache_quality": 78,
        "jpeg_stream_scale": 0.5,
        "jpeg_stream_quality": 68,
        "jpeg_foveal_scale": 0.55,
    }
    if sys.platform == "win32":
        ps_cmd = (
            "$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name); "
            "$ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 2); "
            "$gpus = @((Get-CimInstance Win32_VideoController).Name); "
            "@{ cpu = $cpu; ram_gb = $ram; gpus = $gpus } | ConvertTo-Json -Compress"
        )
        try:
            out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps_cmd], text=True, timeout=10)
            env.update(json.loads(out.strip()))
        except Exception:
            pass
    return env


async def measure_ws_live_video(ws_url: str, ws_headers: Dict[str, str], duration_s: float = 2.0) -> Dict[str, Any]:
    import websockets

    frames = 0
    telemetry_msgs = 0
    total_bytes = 0
    frame_ages: List[float] = []
    encode_times: List[float] = []
    last_dropped = 0
    t0 = time.perf_counter()

    async with websockets.connect(ws_url, additional_headers=ws_headers, max_size=8 * 1024 * 1024) as ws:
        while (time.perf_counter() - t0) < duration_s:
            try:
                msg = await asyncio.wait_for(ws.recv(), timeout=0.35)
            except asyncio.TimeoutError:
                continue
            if isinstance(msg, bytes):
                frames += 1
                total_bytes += len(msg)
            else:
                telemetry_msgs += 1
                try:
                    t = json.loads(msg)
                    if "frame_age_ms" in t:
                        frame_ages.append(float(t["frame_age_ms"]))
                    if "encode_ms" in t and float(t["encode_ms"]) > 0:
                        encode_times.append(float(t["encode_ms"]))
                    if "dropped_frames" in t:
                        last_dropped = int(t["dropped_frames"])
                except Exception:
                    pass

    elapsed = max(0.001, time.perf_counter() - t0)
    return {
        "duration_s": round(elapsed, 2),
        "binary_video_frames": frames,
        "telemetry_messages": telemetry_msgs,
        "streamed_fps": round(frames / elapsed, 2),
        "avg_frame_bytes": int(total_bytes / frames) if frames else 0,
        "dropped_frames": last_dropped,
        "frame_age_ms": stats_summary(frame_ages),
        "stream_encode_ms": stats_summary(encode_times),
    }


def main() -> int:
    native_bin = find_native_binary()
    if not native_bin:
        raise RuntimeError("Native machdive binary not found. Build release first.")

    ad_bin = find_agent_desktop_bin()
    results: Dict[str, Any] = {
        "version": "2.1.0",
        "platform": sys.platform,
        "environment": collect_environment_manifest(),
        "native_binary": str(native_bin),
        "agent_desktop_binary": ad_bin,
        "suites": {},
    }

    # 1. Native Rust 60-frame GPU capture + ingress privacy redaction + 16x16 tile diff
    bench_proc = subprocess.run(
        [str(native_bin), "bench", "--frames", "60"],
        capture_output=True,
        text=True,
        check=True,
    )
    native_bench = json.loads(bench_proc.stdout)
    results["suites"]["native_capture_60frames"] = native_bench

    admin_client = MachDiveClient(port=17420, fps=60, role="admin")
    admin_client.ensure_running()
    obs_client = MachDiveClient(port=17420, fps=60, role="observer", auto_start=False)
    op_client = MachDiveClient(port=17420, fps=60, role="operator", auto_start=False)
    time.sleep(0.5)

    try:
        st = obs_client.status()
        results["environment"]["screen_width"] = st["screen_width"]
        results["environment"]["screen_height"] = st["screen_height"]
        results["environment"]["capture_backend"] = st["capture_backend"]
        results["environment"]["ring_capacity"] = st["ring_capacity"]
        results["environment"]["ring_memory_mb"] = round(st.get("ring_memory_mb", 0.0), 2)

        # Suite A: Clearly separated RAM-cached reads vs fresh on-demand CPU JPEG encodes
        tel_lat: List[float] = []
        fov_cached_lat: List[float] = []
        fov_cached_age: List[float] = []
        fov_fresh_lat: List[float] = []
        delta_cached_lat: List[float] = []
        delta_fresh_lat: List[float] = []
        full_jpg_lat: List[float] = []
        fov_bytes: List[int] = []
        delta_bytes: List[int] = []
        full_jpg_bytes: List[int] = []
        cache_hits = 0

        for _ in range(30):
            t0 = time.perf_counter()
            obs_client.observe(mode="telemetry_only")
            tel_lat.append((time.perf_counter() - t0) * 1000.0)

            t0 = time.perf_counter()
            obs_f = obs_client.observe(mode="foveal", scale=0.55, quality=78, draw_grid=True)
            fov_cached_lat.append((time.perf_counter() - t0) * 1000.0)
            fov_cached_age.append(float(obs_f.get("frame_age_ms", 0.0)))
            fov_bytes.append(int(obs_f["payload_bytes"]))
            if obs_f.get("cache_hit"):
                cache_hits += 1

            t0 = time.perf_counter()
            obs_d = obs_client.observe(mode="delta_patch", quality=78)
            delta_cached_lat.append((time.perf_counter() - t0) * 1000.0)
            delta_bytes.append(int(obs_d["payload_bytes"]))

        # Fresh on-demand encodes (cache explicitly bypassed by non-default quality=82)
        for _ in range(10):
            t0 = time.perf_counter()
            obs_client.observe(mode="foveal", scale=0.55, quality=82, draw_grid=True)
            fov_fresh_lat.append((time.perf_counter() - t0) * 1000.0)

            t0 = time.perf_counter()
            obs_client.observe(mode="delta_patch", quality=82)
            delta_fresh_lat.append((time.perf_counter() - t0) * 1000.0)

        for _ in range(5):
            t0 = time.perf_counter()
            obs_full = obs_client.observe(mode="full", scale=1.0, quality=85)
            full_jpg_lat.append((time.perf_counter() - t0) * 1000.0)
            full_jpg_bytes.append(int(obs_full["payload_bytes"]))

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
            "machdive_telemetry_ms": stats_summary(tel_lat),
            "machdive_foveal_cached_ms": stats_summary(fov_cached_lat),
            "machdive_foveal_cached_frame_age_ms": stats_summary(fov_cached_age),
            "machdive_foveal_fresh_ms": stats_summary(fov_fresh_lat),
            "machdive_foveal_cache_hits": cache_hits,
            "machdive_delta_patch_cached_ms": stats_summary(delta_cached_lat),
            "machdive_delta_patch_fresh_ms": stats_summary(delta_fresh_lat),
            "machdive_full_jpeg_ms": stats_summary(full_jpg_lat),
            "machdive_foveal_bytes_mean": int(statistics.mean(fov_bytes)),
            "machdive_delta_patch_bytes_mean": int(statistics.mean(delta_bytes)),
            "machdive_full_jpeg_bytes_mean": int(statistics.mean(full_jpg_bytes)),
            "agent_desktop_screenshot_ms_mean": round(statistics.mean(ad_shot_lat), 3) if ad_shot_lat else None,
            "agent_desktop_screenshot_bytes_mean": int(statistics.mean(ad_shot_bytes)) if ad_shot_bytes else None,
        }

        # Suite B: Dispatch Overhead (Keep-Alive TCP_NODELAY + WindowCache)
        md_status_lat: List[float] = []
        md_win_lat: List[float] = []
        md_ev_lat: List[float] = []
        for _ in range(30):
            t0 = time.perf_counter()
            obs_client.status()
            md_status_lat.append((time.perf_counter() - t0) * 1000.0)

            t0 = time.perf_counter()
            obs_client.windows()
            md_win_lat.append((time.perf_counter() - t0) * 1000.0)

            t0 = time.perf_counter()
            obs_client.events(since_id=0, limit=10)
            md_ev_lat.append((time.perf_counter() - t0) * 1000.0)

        results["suites"]["dispatch_overhead"] = {
            "machdive_status_ms": stats_summary(md_status_lat),
            "machdive_windows_ms": stats_summary(md_win_lat),
            "machdive_events_ms": stats_summary(md_ev_lat),
        }

        # Suite C: Payload Reduction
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

        # Suite D: Dedicated Stream Encoder WebSocket Live Video Throughput (Header Auth)
        ws_url = obs_client.ws_live_url(frames=True, fps=60, mode="stream")
        ws_headers = obs_client.ws_auth_headers()
        stop_jiggle = threading.Event()

        def jiggle_cursor() -> None:
            x = 400
            while not stop_jiggle.is_set():
                x = 412 if x == 400 else 400
                try:
                    op_client.act([{"op": "move", "x": x, "y": 400}], settle_after=False, return_observation=False)
                except Exception:
                    break
                time.sleep(0.016)

        jt = threading.Thread(target=jiggle_cursor, daemon=True)
        jt.start()
        try:
            time.sleep(0.15)
            ws_stats = asyncio.run(measure_ws_live_video(ws_url, ws_headers, duration_s=2.5))
        finally:
            stop_jiggle.set()
            jt.join(timeout=1.0)
        results["suites"]["ws_live_video"] = ws_stats

        # Suite E: End-to-End Live Notepad Reflex + H.264 Clip (discloses output resolution!)
        t_e2e = time.perf_counter()
        with tempfile.TemporaryDirectory() as td:
            clip_path = str(Path(td) / "e2e_v21.mp4")

            def spawn_notepad() -> None:
                time.sleep(0.15)
                subprocess.Popen(["notepad.exe"])

            st_t = threading.Thread(target=spawn_notepad, daemon=True)
            st_t.start()
            reflex_res = op_client.reflex(
                trigger={"kind": "window_appear", "app": "Notepad"},
                then_steps=[
                    {"op": "focus", "app": "Notepad"},
                    {"op": "paste", "text": "MachDive v2.1 Hardened HyperLive Verification", "enter": True},
                ],
                timeout_ms=4000,
                return_observation=False,
            )
            st_t.join(timeout=1.0)
            clip_res = op_client.clip(seconds=1.2, fps=30, out_path=clip_path)

            op_client.act(
                steps=[
                    {"op": "focus", "app": "Notepad"},
                    {"op": "press", "combo": "ctrl+a"},
                    {"op": "press", "combo": "backspace"},
                    {"op": "sleep", "ms": 30},
                    {"op": "close_window", "app": "Notepad"},
                ],
                allow_destructive=True,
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
                "clip_resolution": f"{clip_res.get('width', 0)}x{clip_res.get('height', 0)}",
                "clip_source_resolution": f"{clip_res.get('source_width', 0)}x{clip_res.get('source_height', 0)}",
                "clip_redacted_frames": clip_res.get("redacted_frames", 0),
                "clip_bytes": clip_res.get("bytes"),
                "clip_encode_ms": round(clip_res.get("encode_ms", 0.0), 2),
                "ffprobe_verified": ffprobe_ok,
            }

    finally:
        admin_client.stop()

    out_dir = ROOT / "benchmarks" / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "windows-live-benchmark.json"
    json_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
