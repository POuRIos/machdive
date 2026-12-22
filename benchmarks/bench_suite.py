"""Honest, multi-run, device-agnostic benchmark suite for MachDive v3.0.0 (Sentinel).

Measures across multiple trials (mean, stdev, min, max, p50, p95, p99) without recording
any host device names, hardware models, OS build numbers, or local user paths:
- Native 60-frame WGC capture + ingress privacy redaction + 16x16 tile diff
- Cached RAM read latency vs fresh on-demand CPU JPEG encode latency
- Cold idle-to-active wake latency (5 cycles) and active vs idle ring-buffer RAM
- Live binary WebSocket video throughput, frame_age_ms, and dropped_frames
- Multi-trial E2E live GUI task benchmark (5 trials) with measured success rate
"""

from __future__ import annotations

import asyncio
import json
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


def percentile(vals: List[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 3)


def stats_summary(vals: List[float]) -> Dict[str, float]:
    if not vals:
        return {"n": 0, "mean": 0.0, "stdev": 0.0, "min": 0.0, "max": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0}
    return {
        "n": len(vals),
        "mean": round(statistics.mean(vals), 3),
        "stdev": round(statistics.stdev(vals), 3) if len(vals) > 1 else 0.0,
        "min": round(min(vals), 3),
        "max": round(max(vals), 3),
        "p50": percentile(vals, 50),
        "p95": percentile(vals, 95),
        "p99": percentile(vals, 99),
    }


def collect_environment_manifest() -> Dict[str, Any]:
    family = "windows" if sys.platform == "win32" else ("macos" if sys.platform == "darwin" else "linux")
    return {
        "platform_family": family,
        "jpeg_cache_quality": 78,
        "jpeg_stream_scale": 0.5,
        "jpeg_stream_quality": 68,
        "jpeg_foveal_scale": 0.55,
    }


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


def measure_idle_wake_cycles(native_bin: Path, cycles: int = 5) -> Dict[str, Any]:
    proc = subprocess.Popen(
        [str(native_bin), "mcp", "--fps", "60", "--role", "operator", "--idle-stop-secs", "1"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def rpc(obj: dict) -> dict:
        proc.stdin.write(json.dumps(obj) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("EOF from machdive mcp during idle wake benchmark")
        return json.loads(line)

    wake_wall_ms: List[float] = []
    wake_reported_ms: List[float] = []
    idle_mem_mb: List[float] = []
    active_mem_mb: List[float] = []
    rid = 1
    try:
        rpc({"jsonrpc": "2.0", "id": rid, "method": "initialize", "params": {}})
        rid += 1
        for _ in range(cycles):
            st_idle = json.loads(
                rpc({"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": "machdive_status", "arguments": {}}})["result"]["content"][0]["text"]
            )
            rid += 1
            idle_mem_mb.append(float(st_idle["ring_memory_mb"]))

            t0 = time.perf_counter()
            obs = rpc({"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": "machdive_observe", "arguments": {"mode": "delta_patch"}}})
            rid += 1
            wall_ms = (time.perf_counter() - t0) * 1000.0
            if "isError" not in obs["result"]:
                wake_wall_ms.append(wall_ms)

            st_act = json.loads(
                rpc({"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": "machdive_status", "arguments": {}}})["result"]["content"][0]["text"]
            )
            rid += 1
            wake_reported_ms.append(float(st_act.get("last_wake_ms", 0.0)))
            active_mem_mb.append(float(st_act["ring_memory_mb"]))

            time.sleep(1.5)
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    return {
        "cycles": cycles,
        "wake_wall_ms": stats_summary(wake_wall_ms),
        "wake_backend_init_ms": stats_summary(wake_reported_ms),
        "idle_ring_memory_mb": stats_summary(idle_mem_mb),
        "active_ring_memory_mb": stats_summary(active_mem_mb),
    }


def main() -> int:
    native_bin = find_native_binary()
    if not native_bin:
        raise RuntimeError("Native machdive binary not found. Build release first.")

    results: Dict[str, Any] = {
        "version": "3.0.0",
        "environment": collect_environment_manifest(),
        "trials_per_suite": 5,
        "suites": {},
    }

    # 1. Native Rust 60-frame GPU capture (5 runs)
    cap_avgs: List[float] = []
    diff_avgs: List[float] = []
    proc_avgs: List[float] = []
    last_native: Dict[str, Any] = {}
    for _ in range(5):
        bp = subprocess.run([str(native_bin), "bench", "--frames", "60"], capture_output=True, text=True, check=True)
        last_native = json.loads(bp.stdout)
        cap_avgs.append(float(last_native["avg_capture_ms"]))
        diff_avgs.append(float(last_native["avg_tile_diff_ms"]))
        proc_avgs.append(float(last_native["avg_processing_ms"]))

    results["suites"]["native_capture_60frames_x5"] = {
        "backend": last_native.get("backend"),
        "avg_capture_ms": stats_summary(cap_avgs),
        "avg_tile_diff_ms": stats_summary(diff_avgs),
        "avg_processing_ms": stats_summary(proc_avgs),
        "foveal_payload_bytes": last_native.get("foveal_payload_bytes"),
        "delta_patch_bytes": last_native.get("delta_patch_bytes"),
    }

    # 2. Cold idle-to-active wake latency & memory drop (5 cycles)
    results["suites"]["idle_wake_lifecycle_x5"] = measure_idle_wake_cycles(native_bin, cycles=5)

    # 3. Warm daemon multi-trial suites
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
        results["environment"]["hardware_hooks_active"] = st["safety"].get("hardware_hooks_active", False)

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

        results["suites"]["observe_latency_breakdown"] = {
            "telemetry_only_ms": stats_summary(tel_lat),
            "foveal_cached_ms": stats_summary(fov_cached_lat),
            "foveal_cached_frame_age_ms": stats_summary(fov_cached_age),
            "foveal_cache_hits": f"{cache_hits}/30",
            "foveal_fresh_encode_ms": stats_summary(fov_fresh_lat),
            "delta_patch_cached_ms": stats_summary(delta_cached_lat),
            "delta_patch_fresh_encode_ms": stats_summary(delta_fresh_lat),
            "full_jpeg_encode_ms": stats_summary(full_jpg_lat),
            "foveal_bytes_mean": int(statistics.mean(fov_bytes)),
            "delta_patch_bytes_mean": int(statistics.mean(delta_bytes)),
            "full_jpeg_bytes_mean": int(statistics.mean(full_jpg_bytes)),
        }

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

        # 4. Multi-trial E2E live GUI task (5 trials) with measured success rate
        e2e_totals: List[float] = []
        e2e_waits: List[float] = []
        e2e_reacts: List[float] = []
        clip_encodes: List[float] = []
        successes = 0
        last_clip_meta: Dict[str, Any] = {}

        if sys.platform == "win32":
            for trial in range(5):
                t_e2e = time.perf_counter()
                with tempfile.TemporaryDirectory() as td:
                    clip_path = str(Path(td) / f"e2e_v3_{trial}.mp4")

                    def spawn_notepad() -> None:
                        time.sleep(0.12)
                        subprocess.Popen(["notepad.exe"])

                    st_t = threading.Thread(target=spawn_notepad, daemon=True)
                    st_t.start()
                    reflex_res = op_client.reflex(
                        trigger={"kind": "window_appear", "process_name": "notepad.exe"},
                        then_steps=[
                            {"op": "focus", "app": "Notepad"},
                            {"op": "paste", "text": f"MachDive v3.0.0 Trial {trial + 1}", "enter": True},
                        ],
                        timeout_ms=4000,
                        return_observation=False,
                    )
                    st_t.join(timeout=1.0)
                    clip_res = op_client.clip(seconds=1.0, fps=30, out_path=clip_path)

                    # Clean close via Admin role (operators can no longer self-approve close_window!)
                    admin_client.act(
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

                    ffprobe_ok = False
                    if Path(clip_path).is_file():
                        pr = subprocess.run(
                            ["ffprobe", "-v", "error", "-show_entries", "format=duration,size", "-of", "json", clip_path],
                            capture_output=True,
                            text=True,
                        )
                        ffprobe_ok = pr.returncode == 0

                    ok = bool(reflex_res.get("triggered")) and bool(clip_res.get("ok")) and ffprobe_ok
                    if ok:
                        successes += 1
                    e2e_totals.append((time.perf_counter() - t_e2e) * 1000.0)
                    e2e_waits.append(float(reflex_res.get("wait_ms", 0.0)))
                    e2e_reacts.append(float(reflex_res.get("reaction_ms", 0.0)))
                    clip_encodes.append(float(clip_res.get("encode_ms", 0.0)))
                    last_clip_meta = clip_res
                time.sleep(0.25)

        results["suites"]["e2e_live_task_x5"] = {
            "trials": 5 if sys.platform == "win32" else 0,
            "successes": successes,
            "success_rate_pct": round((successes / 5.0) * 100.0, 1) if sys.platform == "win32" else 0.0,
            "total_e2e_ms": stats_summary(e2e_totals),
            "reflex_wait_ms": stats_summary(e2e_waits),
            "reflex_reaction_ms": stats_summary(e2e_reacts),
            "clip_encode_ms": stats_summary(clip_encodes),
            "clip_encoder": last_clip_meta.get("encoder"),
            "clip_resolution": f"{last_clip_meta.get('width', 0)}x{last_clip_meta.get('height', 0)}",
        }
    finally:
        admin_client.stop()
        if admin_client._proc is not None and admin_client._proc.poll() is None:
            admin_client._proc.terminate()

    out_dir = ROOT / "benchmarks" / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "windows-live-benchmark.json"
    json_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
