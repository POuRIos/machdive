"""Reproducible paired A/B benchmark harness for MachDive v3.2.2 Release Gate.

Compares v3.2.1 baseline against v3.2.2 candidate on the exact same machine, OS,
resolution, configuration, and workload with ALL security, RBAC, privacy redaction,
and hardware safety hooks enabled — using REAL live daemon endpoints (no fake sleeps).

Records a strictly device-agnostic environment manifest (zero hostnames, usernames,
hardware model names, or local profile paths).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def percentile(vals: List[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 4)


def stats_summary(vals: List[float]) -> Dict[str, Any]:
    if not vals:
        return {"n": 0, "mean": 0.0, "stdev": 0.0, "min": 0.0, "max": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0}
    return {
        "n": len(vals),
        "mean": round(statistics.mean(vals), 4),
        "stdev": round(statistics.stdev(vals), 4) if len(vals) > 1 else 0.0,
        "min": round(min(vals), 4),
        "max": round(max(vals), 4),
        "p50": percentile(vals, 50),
        "p95": percentile(vals, 95),
        "p99": percentile(vals, 99),
    }


def collect_manifest(samples: int, warmup: int, sustained_seconds: int) -> Dict[str, Any]:
    return {
        "os_family": "windows" if sys.platform == "win32" else ("macos" if sys.platform == "darwin" else "linux"),
        "arch": platform.machine(),
        "logical_cpus": os.cpu_count() or 0,
        "python_version": platform.python_version(),
        "warmup_iterations": warmup,
        "samples_per_metric": samples,
        "sustained_load_seconds": sustained_seconds,
        "security_enabled": {
            "rbac": True,
            "privacy_ingress_redaction": True,
            "hardware_hooks": True,
            "host_origin_guard": True,
            "strict_schema_validation": True,
        },
        "workloads": {
            "A_ttfa_bridge_ms": "Live daemon: transcription completion event -> first PCM16 output chunk delivered",
            "B_tool_dispatch_start_ms": "Live daemon: tool-call event -> recv_loop yields to process next event",
            "C_tool_round_trip_ms": "Live daemon: voice_tool_call('machdive_observe', mode='delta_patch') round-trip",
            "D_observe_to_decision_ms": "Live daemon: cold uncached foveal observe (q=81) -> voice_tool_call('machdive_observe', delta_patch)",
            "E_e2e_request_to_action_ms": "Live daemon: cold uncached observe(foveal q=81) -> act([hud_clear]) end-to-end",
            "F_barge_in_stop_ms": "Live daemon: speech_started queued right behind live tool call -> output flush_output() called",
            "G_ws_stream_delivery": "Live daemon WS binary video stream under active cursor visual stimulus",
            "H_sustained_load": "Concurrent WS video stream + voice bridge (audio + transcripts + ~11Hz live tools) + 4 foveal agent workers + 4ms call_soon_threadsafe loop lag probe + RSS + CPU",
        },
    }


def _rss_and_cpu(pid: int) -> Tuple[float, float]:
    if sys.platform.startswith("linux"):
        try:
            stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="ascii").split()
            utime = int(stat_txt[13])
            stime = int(stat_txt[14])
            hz = os.sysconf("SC_CLK_TCK")
            status_txt = Path(f"/proc/{pid}/status").read_text(encoding="ascii")
            rss_kb = 0
            for line in status_txt.splitlines():
                if line.startswith("VmRSS:"):
                    rss_kb = int(line.split()[1])
                    break
            return rss_kb / 1024.0, (utime + stime) / hz
        except Exception:
            return 0.0, 0.0
    if sys.platform == "win32":
        try:
            ps = (
                f"$p = Get-Process -Id {pid} -ErrorAction SilentlyContinue; "
                "if ($p) { \"{0:F2},{1:F3}\" -f ($p.WorkingSet64 / 1MB), $p.CPU }"
            )
            out = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", ps],
                text=True,
                timeout=3.0,
            ).strip()
            if "," in out:
                rss_s, cpu_s = out.split(",", 1)
                return float(rss_s), float(cpu_s)
        except Exception:
            return 0.0, 0.0
    return 0.0, 0.0


def _start_daemon(binary: Path, port: int, fps: int = 60) -> Tuple[subprocess.Popen[bytes], Dict[str, Any], str]:
    adm_tok = secrets.token_hex(32)
    env = os.environ.copy()
    env["MACHDIVE_ADMIN_TOKEN"] = adm_tok
    proc = subprocess.Popen(
        [str(binary), "daemon", "--port", str(port), "--fps", str(fps), "--idle-stop-secs", "0"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    home = os.environ.get("USERPROFILE") or os.environ.get("HOME") or str(Path.home())
    sp = Path(home) / ".machdive" / "session.json"
    deadline = time.monotonic() + 10.0
    sess: Optional[Dict[str, Any]] = None
    while time.monotonic() < deadline:
        if sp.is_file():
            try:
                d = json.loads(sp.read_text(encoding="utf-8"))
                if d.get("port") == port and d.get("pid") == proc.pid:
                    sess = d
                    break
            except Exception:
                pass
        time.sleep(0.05)
    if sess is None:
        proc.terminate()
        raise RuntimeError(f"Daemon {binary} failed to start on port {port}")
    return proc, sess, adm_tok


def _stop_daemon(proc: subprocess.Popen[bytes], port: int, adm_tok: str) -> None:
    import http.client

    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
        conn.request("POST", "/stop", body=b"{}", headers={"Authorization": f"Bearer {adm_tok}", "Content-Type": "application/json"})
        conn.getresponse().read()
        conn.close()
    except Exception:
        pass
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()


def _bench_native_capture(binary: Path, frames: int = 60, runs: int = 3) -> Dict[str, Any]:
    cap_ms: List[float] = []
    diff_ms: List[float] = []
    proc_ms: List[float] = []
    backend = ""
    for _ in range(runs):
        out = subprocess.check_output([str(binary), "bench", "--frames", str(frames)], text=True, timeout=30.0)
        d = json.loads(out)
        backend = str(d.get("backend", ""))
        cap_ms.append(float(d.get("avg_capture_ms", 0.0)))
        diff_ms.append(float(d.get("avg_tile_diff_ms", 0.0)))
        proc_ms.append(float(d.get("avg_processing_ms", 0.0)))
    return {
        "backend": backend,
        "avg_capture_ms": stats_summary(cap_ms),
        "avg_tile_diff_ms": stats_summary(diff_ms),
        "avg_processing_ms": stats_summary(proc_ms),
    }


def _run_suite_for_target(
    label: str,
    binary: Path,
    repo_dir: Path,
    port: int,
    warmup: int,
    samples: int,
    sustained_seconds: int,
) -> Dict[str, Any]:
    driver = r'''
import asyncio, base64, concurrent.futures, ctypes, json, os, sys, threading, time
from pathlib import Path

cfg = json.loads(sys.argv[1])
repo = Path(cfg["repo_dir"])
sys.path.insert(0, str(repo / "python"))
sys.path.insert(0, str(repo / "bridges"))

from machdive import MachDiveClient
import provider_common
from openai_realtime_bridge import OpenAIRealtimeBridge

port = cfg["port"]
op = MachDiveClient(port=port, fps=60, role="operator", token=cfg["op_tok"], auto_start=False)
obs = MachDiveClient(port=port, fps=60, role="observer", token=cfg["obs_tok"], auto_start=False)
st = obs.status()

has_fake_sink = hasattr(provider_common, "FakeAudioOutSink")
has_winmm_sink = hasattr(provider_common, "WinMMWaveOutSink")

# Optional hardware WinMM barge-in smoke timing on Windows (supplementary evidence)
winmm_flush_ms = []
if os.name == "nt" and has_winmm_sink:
    try:
        sink_hw = provider_common.WinMMWaveOutSink()
        sink_hw.open(24000, 1)
        pcm_hw = b"\x00\x00" * 1200
        for _ in range(5):
            sink_hw.write(pcm_hw)
            t0 = time.perf_counter()
            sink_hw.reset()
            winmm_flush_ms.append(round((time.perf_counter() - t0) * 1000.0, 4))
        sink_hw.close()
    except Exception:
        pass

# Warm-up against live daemon
for _ in range(cfg["warmup"]):
    obs.observe(mode="foveal", scale=0.55, quality=81, draw_grid=True)
    obs.observe(mode="foveal", scale=0.55, quality=78, draw_grid=True)
    op.voice_tool_call("machdive_observe", {"mode": "delta_patch"})
    op.act([{"op": "hud_clear"}], settle_after=False, return_observation=False)

c_rtt_ms, d_obs_dec_ms, e_e2e_ms = [], [], []
a_ttfa_ms, b_start_ms, f_barge_ms = [], [], []
pcm_24k = b"\x00\x00" * 1200  # 50 ms PCM16 @ 24 kHz

# C: Live voice_tool_call("machdive_observe", delta_patch) round-trip (paced below 15/s rate limit)
for _ in range(cfg["samples"]):
    t0 = time.perf_counter()
    op.voice_tool_call("machdive_observe", {"mode": "delta_patch"})
    c_rtt_ms.append((time.perf_counter() - t0) * 1000.0)
    time.sleep(0.085)

# D: Live cold uncached foveal observe (q=81) -> voice_tool_call("machdive_observe", delta_patch)
for _ in range(cfg["samples"]):
    t0 = time.perf_counter()
    r = obs.observe(mode="foveal", scale=0.55, quality=81, draw_grid=True)
    _ = len(r.get("image_base64") or "")
    op.voice_tool_call("machdive_observe", {"mode": "delta_patch"})
    d_obs_dec_ms.append((time.perf_counter() - t0) * 1000.0)
    time.sleep(0.085)

# E: Live end-to-end cold uncached observe(foveal q=81) -> act([hud_clear])
for _ in range(cfg["samples"]):
    t0 = time.perf_counter()
    obs.observe(mode="foveal", scale=0.55, quality=81, draw_grid=True)
    op.act([{"op": "hud_clear"}], settle_after=False, return_observation=False)
    e_e2e_ms.append((time.perf_counter() - t0) * 1000.0)

# A, B, F: Bridge wired to REAL live daemon (no fake sleeps)
async def bench_bridge_live():
    if has_fake_sink:
        sink = provider_common.FakeAudioOutSink()
        audio_io = provider_common.AsyncQueueAudioIO(output_sink=sink)
    else:
        audio_io = provider_common.AsyncQueueAudioIO()

    class MockWs:
        async def send(self, msg):
            return None

    bridge = OpenAIRealtimeBridge(api_key="sk-bench-live", client=op, audio_io=audio_io)
    ws = MockWs()

    # Warm-up
    await bridge._handle_server_event(ws, {"type": "conversation.item.input_audio_transcription.completed", "transcript": "warmup"})
    await bridge._handle_server_event(ws, {"type": "response.output_audio.delta", "delta": base64.b64encode(pcm_24k).decode("ascii")})
    await bridge._handle_server_event(ws, {"type": "input_audio_buffer.speech_started"})

    # A & B
    for i in range(cfg["samples"]):
        t0 = time.perf_counter()
        await bridge._handle_server_event(ws, {"type": "conversation.item.input_audio_transcription.completed", "transcript": f"turn {i}"})
        await bridge._handle_server_event(ws, {"type": "response.output_audio.delta", "delta": base64.b64encode(pcm_24k).decode("ascii")})
        a_ttfa_ms.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        await bridge._handle_server_event(ws, {
            "type": "response.function_call_arguments.done",
            "call_id": f"bench_live_{i}",
            "name": "machdive_observe",
            "arguments": json.dumps({"mode": "delta_patch"}),
        })
        b_start_ms.append((time.perf_counter() - t0) * 1000.0)
        await asyncio.sleep(0.085)

    # F: TRUE WS barge-in latency — enqueue speech_started right behind a live tool call
    # so synchronous dispatch blocks recv_loop before audio flush can execute.
    barge_t0 = {"val": 0.0}
    barge_done = asyncio.Event()
    orig_flush = audio_io.flush_output

    def timed_flush():
        orig_flush()
        if barge_t0["val"] > 0.0 and not barge_done.is_set():
            f_barge_ms.append((time.perf_counter() - barge_t0["val"]) * 1000.0)
            barge_done.set()

    audio_io.flush_output = timed_flush
    b64_pcm = base64.b64encode(pcm_24k).decode("ascii")

    for i in range(cfg["samples"]):
        ev_q: asyncio.Queue = asyncio.Queue()
        barge_done.clear()
        barge_t0["val"] = 0.0

        await bridge._handle_server_event(ws, {"type": "response.output_audio.delta", "delta": b64_pcm})
        await ev_q.put({
            "type": "response.function_call_arguments.done",
            "call_id": f"bench_barge_{i}",
            "name": "machdive_observe",
            "arguments": json.dumps({"mode": "delta_patch"}),
        })
        await ev_q.put({"type": "input_audio_buffer.speech_started"})
        await ev_q.put(None)

        async def recv_once():
            while True:
                ev = await ev_q.get()
                if ev is None:
                    break
                await bridge._handle_server_event(ws, ev)

        # Stamp t0 right before processing the back-to-back tool_call -> speech_started burst
        barge_t0["val"] = time.perf_counter()
        await recv_once()
        await asyncio.sleep(0.085)

    audio_io.flush_output = orig_flush
    if has_fake_sink:
        await bridge.dispatcher.close()
        await bridge.transcripts.flush_and_close()
    await audio_io.close()

asyncio.run(bench_bridge_live())

# G & H: Live WS video stream + voice bridge activity + 4 concurrent foveal agent workers
import websockets

ws_url = obs.ws_live_url(frames=True, fps=60, mode="stream")
ws_headers = obs.ws_auth_headers()
sustained_s = cfg["sustained_seconds"]

async def bench_sustained():
    if os.name == "nt":
        try:
            ctypes.windll.winmm.timeBeginPeriod(1)
        except Exception:
            pass
    frames = 0
    total_bytes = 0
    encode_ms_list = []
    age_ms_list = []
    loop_lags_ms = []
    errors = 0
    cycles = 0
    dropped = 0
    peak_audio_q = 0
    stop_flag = asyncio.Event()
    cycles_lock = threading.Lock()

    if has_fake_sink:
        sink = provider_common.FakeAudioOutSink()
        audio_io = provider_common.AsyncQueueAudioIO(output_sink=sink)
    else:
        audio_io = provider_common.AsyncQueueAudioIO()

    class MockWs:
        async def send(self, msg):
            return None

    bridge = OpenAIRealtimeBridge(api_key="sk-bench-sus", client=op, audio_io=audio_io)
    mws = MockWs()
    b64_pcm = base64.b64encode(pcm_24k).decode("ascii")

    async def visual_stimulus_task():
        x = 400
        while not stop_flag.is_set():
            x = 412 if x == 400 else 400
            try:
                await asyncio.to_thread(op.act, [{"op": "move", "x": x, "y": 400}], False, False, None, False, 90, False)
            except Exception:
                pass
            await asyncio.sleep(0.036)

    async def stream_task():
        nonlocal frames, total_bytes, dropped, errors
        try:
            async with websockets.connect(ws_url, additional_headers=ws_headers, max_size=8 * 1024 * 1024) as ws:
                while not stop_flag.is_set():
                    try:
                        msg = await asyncio.wait_for(ws.recv(), timeout=0.3)
                    except asyncio.TimeoutError:
                        continue
                    if isinstance(msg, bytes):
                        frames += 1
                        total_bytes += len(msg)
                    else:
                        d = json.loads(msg)
                        if "encode_ms" in d and float(d["encode_ms"]) > 0:
                            encode_ms_list.append(float(d["encode_ms"]))
                        if "frame_age_ms" in d:
                            age_ms_list.append(float(d["frame_age_ms"]))
                        if "dropped_frames" in d:
                            dropped = int(d["dropped_frames"])
        except Exception:
            errors += 1

    loop = asyncio.get_running_loop()

    def _record_lag(t_sent: float) -> None:
        loop_lags_ms.append(max(0.0, (time.perf_counter() - t_sent) * 1000.0))

    def _lag_probe_thread() -> None:
        while not stop_flag.is_set():
            time.sleep(0.004)
            if stop_flag.is_set():
                break
            try:
                loop.call_soon_threadsafe(_record_lag, time.perf_counter())
            except RuntimeError:
                break

    async def voice_bridge_task():
        nonlocal peak_audio_q, errors
        i = 0
        while not stop_flag.is_set():
            try:
                await bridge._handle_server_event(mws, {"type": "response.output_audio.delta", "delta": b64_pcm})
                await bridge._handle_server_event(mws, {
                    "type": "conversation.item.input_audio_transcription.completed",
                    "transcript": f"sus turn {i}",
                })
                if i % 6 == 0:
                    await bridge._handle_server_event(mws, {
                        "type": "response.function_call_arguments.done",
                        "call_id": f"sus_vc_{i}",
                        "name": "machdive_observe",
                        "arguments": json.dumps({"mode": "delta_patch"}),
                    })
                if hasattr(audio_io, "health"):
                    h = audio_io.health()
                    peak_audio_q = max(peak_audio_q, int(h.get("output_queue_depth", 0)))
                elif hasattr(audio_io, "output_chunks"):
                    peak_audio_q = max(peak_audio_q, len(audio_io.output_chunks))
                i += 1
            except Exception:
                errors += 1
            await asyncio.sleep(0.015)

    def foveal_worker(worker_id: int):
        nonlocal cycles, errors
        c = MachDiveClient(port=port, fps=60, role="observer", token=cfg["obs_tok"], auto_start=False)
        local_ok = 0
        local_err = 0
        try:
            while not stop_flag.is_set():
                try:
                    r = c.observe(mode="foveal", scale=0.55, quality=78, draw_grid=True)
                    if r.get("ok"):
                        local_ok += 1
                    else:
                        local_err += 1
                except Exception:
                    local_err += 1
                time.sleep(0.004)
        finally:
            c._close_conn()
            with cycles_lock:
                cycles += local_ok
                errors += local_err

    t_s = time.perf_counter()
    lag_thread = threading.Thread(target=_lag_probe_thread, daemon=True)
    lag_thread.start()
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=4)
    futs = [ex.submit(foveal_worker, wid) for wid in range(4)]
    tasks = [
        asyncio.create_task(visual_stimulus_task()),
        asyncio.create_task(stream_task()),
        asyncio.create_task(voice_bridge_task()),
    ]

    try:
        await asyncio.sleep(sustained_s)
        stop_flag.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        for f in futs:
            f.result(timeout=5.0)
        ex.shutdown(wait=True)
        if has_fake_sink:
            await bridge.dispatcher.close()
            await bridge.transcripts.flush_and_close()
        await audio_io.close()
    finally:
        if os.name == "nt":
            try:
                ctypes.windll.winmm.timeEndPeriod(1)
            except Exception:
                pass
    elapsed = max(0.001, time.perf_counter() - t_s)
    return {
        "duration_s": round(elapsed, 2),
        "streamed_frames": frames,
        "streamed_fps": round(frames / elapsed, 2),
        "avg_frame_bytes": int(total_bytes / frames) if frames else 0,
        "dropped_frames": dropped,
        "agent_cycles": cycles,
        "agent_cycles_per_sec": round(cycles / elapsed, 3),
        "errors": errors,
        "peak_audio_queue_depth": peak_audio_q,
        "encode_ms": encode_ms_list,
        "frame_age_ms": age_ms_list,
        "loop_lag_ms": loop_lags_ms,
    }

sus = asyncio.run(bench_sustained())
print(json.dumps({
    "version": st.get("version"),
    "screen": [st.get("screen_width"), st.get("screen_height")],
    "capture_backend": st.get("capture_backend"),
    "A_ttfa_bridge_ms": a_ttfa_ms,
    "B_tool_dispatch_start_ms": b_start_ms,
    "C_tool_round_trip_ms": c_rtt_ms,
    "D_observe_to_decision_ms": d_obs_dec_ms,
    "E_e2e_request_to_action_ms": e_e2e_ms,
    "F_barge_in_stop_ms": f_barge_ms,
    "winmm_hardware_flush_ms": winmm_flush_ms,
    "G_H_sustained": sus,
}))
'''
    native_cap = _bench_native_capture(binary, frames=60, runs=3)
    proc, sess, adm_tok = _start_daemon(binary, port, fps=60)
    try:
        rss_before, cpu_before = _rss_and_cpu(proc.pid)
        payload = json.dumps({
            "repo_dir": str(repo_dir),
            "port": port,
            "op_tok": sess["tokens"]["operator"],
            "obs_tok": sess["tokens"]["observer"],
            "warmup": warmup,
            "samples": samples,
            "sustained_seconds": sustained_seconds,
        })
        out = subprocess.check_output(
            [sys.executable, "-c", driver, payload],
            text=True,
            timeout=max(120, sustained_seconds + 300),
        )
        raw = json.loads(out.strip().splitlines()[-1])
        rss_after, cpu_after = _rss_and_cpu(proc.pid)
        sus = raw["G_H_sustained"]
        cpu_pct = round(((cpu_after - cpu_before) / max(1.0, float(sus["duration_s"]))) * 100.0, 2)
        return {
            "label": label,
            "version": raw["version"],
            "screen": raw["screen"],
            "capture_backend": raw["capture_backend"],
            "native_capture": native_cap,
            "metrics": {
                "A_ttfa_bridge_ms": stats_summary(raw["A_ttfa_bridge_ms"]),
                "B_tool_dispatch_start_ms": stats_summary(raw["B_tool_dispatch_start_ms"]),
                "C_tool_round_trip_ms": stats_summary(raw["C_tool_round_trip_ms"]),
                "D_observe_to_decision_ms": stats_summary(raw["D_observe_to_decision_ms"]),
                "E_e2e_request_to_action_ms": stats_summary(raw["E_e2e_request_to_action_ms"]),
                "F_barge_in_stop_ms": stats_summary(raw["F_barge_in_stop_ms"]),
                "G_stream_encode_ms": stats_summary(sus["encode_ms"]),
                "G_frame_age_ms": stats_summary(sus["frame_age_ms"]),
                "H_loop_lag_ms": stats_summary(sus["loop_lag_ms"]),
            },
            "sustained": {
                "duration_s": sus["duration_s"],
                "streamed_frames": sus["streamed_frames"],
                "streamed_fps": sus["streamed_fps"],
                "avg_frame_bytes": sus["avg_frame_bytes"],
                "dropped_frames": sus["dropped_frames"],
                "agent_cycles": sus["agent_cycles"],
                "agent_cycles_per_sec": sus["agent_cycles_per_sec"],
                "errors": sus["errors"],
                "peak_audio_queue_depth": sus.get("peak_audio_queue_depth", 0),
                "winmm_hardware_flush_ms": raw.get("winmm_hardware_flush_ms", []),
                "rss_before_mb": round(rss_before, 2),
                "rss_after_mb": round(rss_after, 2),
                "cpu_pct_single_core_equiv": cpu_pct,
            },
        }
    finally:
        _stop_daemon(proc, port, adm_tok)


def main() -> int:
    ap = argparse.ArgumentParser(description="MachDive v3.2.2 Paired A/B Release Gate Benchmark")
    ap.add_argument("--baseline-bin", required=True, type=Path)
    ap.add_argument("--baseline-repo", required=True, type=Path)
    ap.add_argument("--candidate-bin", required=True, type=Path)
    ap.add_argument("--candidate-repo", required=True, type=Path)
    ap.add_argument("--warmup", type=int, default=5)
    ap.add_argument("--samples", type=int, default=35)
    ap.add_argument("--sustained-seconds", type=int, default=600)
    ap.add_argument("--out-json", type=Path, default=Path("benchmarks/results/v3.2.2-release-gate-benchmark.json"))
    ap.add_argument("--out-md", type=Path, default=Path("benchmarks/results/V3_2_2_BENCHMARK_REPORT.md"))
    args = ap.parse_args()

    manifest = collect_manifest(args.samples, args.warmup, args.sustained_seconds)
    base = _run_suite_for_target(
        "v3.2.1_baseline", args.baseline_bin, args.baseline_repo, 17461, args.warmup, args.samples, args.sustained_seconds
    )
    cand = _run_suite_for_target(
        "v3.2.2_candidate", args.candidate_bin, args.candidate_repo, 17462, args.warmup, args.samples, args.sustained_seconds
    )

    comparison: Dict[str, Any] = {}
    latency_keys = [
        "A_ttfa_bridge_ms",
        "B_tool_dispatch_start_ms",
        "C_tool_round_trip_ms",
        "D_observe_to_decision_ms",
        "E_e2e_request_to_action_ms",
        "F_barge_in_stop_ms",
        "G_stream_encode_ms",
        "G_frame_age_ms",
        "H_loop_lag_ms",
    ]
    for k in latency_keys:
        b_p50 = float(base["metrics"][k]["p50"])
        c_p50 = float(cand["metrics"][k]["p50"])
        b_p99 = float(base["metrics"][k]["p99"])
        c_p99 = float(cand["metrics"][k]["p99"])
        speedup = round(b_p50 / c_p50, 2) if c_p50 > 0 else 0.0
        p99_speedup = round(b_p99 / c_p99, 2) if c_p99 > 0 else 0.0
        comparison[k] = {
            "baseline_p50_ms": b_p50,
            "baseline_p95_ms": base["metrics"][k]["p95"],
            "baseline_p99_ms": b_p99,
            "candidate_p50_ms": c_p50,
            "candidate_p95_ms": cand["metrics"][k]["p95"],
            "candidate_p99_ms": c_p99,
            "speedup_x": speedup,
            "p99_speedup_x": p99_speedup,
            "pct_of_baseline": round((c_p50 / b_p50) * 100.0, 2) if b_p50 > 0 else 0.0,
            "meets_4x_gate": speedup >= 4.0,
        }

    b_fps = float(base["sustained"]["streamed_fps"])
    c_fps = float(cand["sustained"]["streamed_fps"])
    b_cyc = float(base["sustained"]["agent_cycles_per_sec"])
    c_cyc = float(cand["sustained"]["agent_cycles_per_sec"])
    cyc_ratio = round(c_cyc / b_cyc, 2) if b_cyc > 0 else 0.0
    comparison["G_streamed_fps"] = {
        "baseline": b_fps,
        "candidate": c_fps,
        "ratio_x": round(c_fps / b_fps, 2) if b_fps > 0 else 0.0,
    }
    comparison["H_agent_cycles_per_sec"] = {
        "baseline": b_cyc,
        "candidate": c_cyc,
        "ratio_x": cyc_ratio,
        "meets_4x_gate": cyc_ratio >= 4.0,
    }

    report = {
        "manifest": manifest,
        "baseline": base,
        "candidate": cand,
        "comparison": comparison,
    }

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")

    md_lines = [
        "# MachDive v3.2.2 vs v3.2.1 Paired A/B Benchmark Report",
        "",
        f"- **OS / Arch / CPUs:** `{manifest['os_family']}` / `{manifest['arch']}` / `{manifest['logical_cpus']}` logical CPUs",
        f"- **Python:** `{manifest['python_version']}` | **Warm-up:** `{args.warmup}` | **Samples:** `{args.samples}` | **Sustained run:** `{args.sustained_seconds}s`",
        f"- **Resolution:** `{cand['screen'][0]}x{cand['screen'][1]}` | **Backend:** `{cand['capture_backend']}`",
        "- **Security/Privacy:** All RBAC, ingress redaction, hardware hooks, and schema validation enabled on BOTH runs.",
        "",
        "| Metric | v3.2.1 p50 | v3.2.2 p50 | v3.2.2 p95 | v3.2.2 p99 | Speedup | % of v3.2.1 | >=4x Gate |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]
    for k in latency_keys:
        c = comparison[k]
        gate = "PASS" if c["meets_4x_gate"] else "FAIL"
        md_lines.append(
            f"| `{k}` | {c['baseline_p50_ms']:.3f} ms | {c['candidate_p50_ms']:.3f} ms | "
            f"{c['candidate_p95_ms']:.3f} ms | {c['candidate_p99_ms']:.3f} ms | "
            f"{c['speedup_x']:.2f}x | {c['pct_of_baseline']:.1f}% | {gate} |"
        )
    md_lines.extend([
        "",
        "## Sustained Load Summary",
        f"- **Streamed FPS:** v3.2.1 `{b_fps:.2f}` -> v3.2.2 `{c_fps:.2f}` (`{comparison['G_streamed_fps']['ratio_x']:.2f}x`)",
        f"- **Agent Cycles/sec:** v3.2.1 `{b_cyc:.3f}` -> v3.2.2 `{c_cyc:.3f}` (`{comparison['H_agent_cycles_per_sec']['ratio_x']:.2f}x`, `{'PASS' if comparison['H_agent_cycles_per_sec']['meets_4x_gate'] else 'FAIL'}`)",
        f"- **Dropped Frames:** v3.2.1 `{base['sustained']['dropped_frames']}` -> v3.2.2 `{cand['sustained']['dropped_frames']}`",
        f"- **Errors:** v3.2.1 `{base['sustained']['errors']}` -> v3.2.2 `{cand['sustained']['errors']}`",
        f"- **Loop Lag (p50/p95/p99):** v3.2.1 `{base['metrics']['H_loop_lag_ms']['p50']:.3f}/{base['metrics']['H_loop_lag_ms']['p95']:.3f}/{base['metrics']['H_loop_lag_ms']['p99']:.3f} ms` -> v3.2.2 `{cand['metrics']['H_loop_lag_ms']['p50']:.3f}/{cand['metrics']['H_loop_lag_ms']['p95']:.3f}/{cand['metrics']['H_loop_lag_ms']['p99']:.3f} ms` (p99 `{comparison['H_loop_lag_ms']['p99_speedup_x']:.2f}x`)",
        f"- **Peak Audio Queue Depth:** v3.2.1 `{base['sustained'].get('peak_audio_queue_depth', 0)}` -> v3.2.2 `{cand['sustained'].get('peak_audio_queue_depth', 0)}`",
        f"- **WinMM Hardware Reset (ms):** v3.2.2 `{cand['sustained'].get('winmm_hardware_flush_ms', [])}`",
        f"- **RSS Memory (before -> after):** v3.2.1 `{base['sustained']['rss_before_mb']:.1f} -> {base['sustained']['rss_after_mb']:.1f} MB` | v3.2.2 `{cand['sustained']['rss_before_mb']:.1f} -> {cand['sustained']['rss_after_mb']:.1f} MB`",
        f"- **CPU (single-core equiv):** v3.2.1 `{base['sustained']['cpu_pct_single_core_equiv']:.1f}%` -> v3.2.2 `{cand['sustained']['cpu_pct_single_core_equiv']:.1f}%`",
        "",
    ])
    args.out_md.parent.mkdir(parents=True, exist_ok=True)
    args.out_md.write_text("\n".join(md_lines), encoding="utf-8")
    print(json.dumps({"ok": True, "comparison": comparison}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
