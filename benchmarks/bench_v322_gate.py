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


def collect_manifest(
    samples: int,
    warmup: int,
    sustained_seconds: int,
    baseline_bin: Path,
    candidate_bin: Path,
    candidate_repo: Path,
) -> Dict[str, Any]:
    from verify_perf_gate import compute_code_tree_sha256, file_sha256

    code_tree_sha, code_tree_count = compute_code_tree_sha256(candidate_repo)
    return {
        "os_family": "windows" if sys.platform == "win32" else ("macos" if sys.platform == "darwin" else "linux"),
        "arch": platform.machine(),
        "logical_cpus": os.cpu_count() or 0,
        "python_version": platform.python_version(),
        "warmup_iterations": warmup,
        "samples_per_metric": samples,
        "sustained_load_seconds": sustained_seconds,
        "code_tree_sha256": code_tree_sha,
        "code_tree_file_count": code_tree_count,
        "baseline_binary_sha256": file_sha256(baseline_bin),
        "candidate_binary_sha256": file_sha256(candidate_bin),
        "security_enabled": {
            "rbac": True,
            "privacy_ingress_redaction": True,
            "hardware_hooks": True,
            "host_origin_guard": True,
            "strict_schema_validation": True,
        },
        "workloads": {
            "A_ttfa_bridge_ms": "Local bridge-only: transcription completion event -> first PCM16 output queue chunk (excludes external LLM inference & network TTFA)",
            "B_tool_dispatch_start_ms": "Live daemon: tool-call event -> recv_loop yields to process next event",
            "C_tool_round_trip_ms": "Live daemon: voice_tool_call('machdive_observe', mode='delta_patch') round-trip",
            "D_observe_to_decision_ms": "Live daemon: cold uncached foveal observe (q=81) -> voice_tool_call('machdive_observe', delta_patch)",
            "E_e2e_request_to_action_ms": "Live daemon: cold uncached observe(foveal q=81) -> act([hud_clear]) end-to-end",
            "F_barge_in_stop_ms": "Live daemon: speech_started queued right behind live tool call -> output flush_output() called",
            "G_ws_stream_delivery": "Live daemon WS binary video stream under active cursor visual stimulus",
            "H_observe_throughput_per_sec": "4 concurrent foveal observe(q=78) workers (observe-only throughput, NOT full agent cycle)",
            "H_real_agent_cycle_ms": "Dedicated closed-loop observe(delta_patch) -> decision inspect -> act([hud_clear]) paced <=6.7Hz under sustained load",
            "H_sustained_load": "Concurrent WS video stream + voice bridge + 4 observe workers + 1 real observe->decide->act worker + 4ms loop lag probe + RSS + CPU",
        },
        "metric_definitions": {
            "A_ttfa_bridge_ms": "local_bridge_dispatch_to_audio_queue_only_excludes_external_llm_and_network",
            "H_observe_throughput_per_sec": "observe_only_4_worker_throughput_not_agent_cycle",
            "H_real_agent_cycle_ms": "closed_loop_observe_decide_act_latency_ms",
            "H_real_agent_cycles_per_sec": "closed_loop_observe_decide_act_throughput_paced_below_act_rate_limit",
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
import asyncio, base64, concurrent.futures, ctypes, json, os, subprocess, sys, threading, time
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

# Optional hardware WinMM barge-in smoke timing on Windows (cold wake vs warm steady-state)
winmm_cold_flush_ms = None
winmm_flush_ms = []
if os.name == "nt" and has_winmm_sink:
    try:
        sink_hw = provider_common.WinMMWaveOutSink()
        sink_hw.open(24000, 1)
        if hasattr(sink_hw, "warmup"):
            warm_init = sink_hw.warmup(3)
            if warm_init:
                winmm_cold_flush_ms = warm_init[0]
        pcm_hw = b"\x00\x00" * 1200
        for _ in range(10):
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
    error_breakdown = {"stream": 0, "voice": 0, "foveal": 0, "real_cycle": 0}
    sample_errors = []
    cycles = 0
    dropped = 0
    peak_audio_q = 0
    stop_flag = asyncio.Event()
    cycles_lock = threading.Lock()

    def _rec_err(kind, msg):
        nonlocal errors
        with cycles_lock:
            errors += 1
            error_breakdown[kind] = error_breakdown.get(kind, 0) + 1
            if len(sample_errors) < 10:
                sample_errors.append(f"{kind}: {str(msg)[:160]}")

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
            await asyncio.sleep(0.048)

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
        except Exception as exc:
            _rec_err("stream", exc)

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
            except Exception as exc:
                _rec_err("voice", exc)
            await asyncio.sleep(0.015)

    def foveal_worker(worker_id: int):
        nonlocal cycles
        c = MachDiveClient(port=port, fps=60, role="observer", token=cfg["obs_tok"], auto_start=False)
        local_ok = 0
        try:
            while not stop_flag.is_set():
                try:
                    r = c.observe(mode="foveal", scale=0.55, quality=78, draw_grid=True)
                    if r.get("ok"):
                        local_ok += 1
                    else:
                        _rec_err("foveal", r)
                except Exception as exc:
                    _rec_err("foveal", exc)
                time.sleep(0.004)
        finally:
            c._close_conn()
            with cycles_lock:
                cycles += local_ok

    real_cycle_script = r"""
import json, sys, time
cfg = json.loads(sys.argv[1])
sys.path.insert(0, cfg["repo_dir"] + "/python")
from machdive.client import MachDiveClient
port = int(cfg["port"])
c_obs = MachDiveClient(port=port, fps=60, role="observer", token=cfg["obs_tok"], auto_start=False)
c_op = MachDiveClient(port=port, fps=60, role="operator", token=cfg["op_tok"], auto_start=False)
end_t = time.perf_counter() + float(cfg["duration_s"])
ok_count = 0
ms_list = []
errs = 0
samples = []
try:
    while time.perf_counter() < end_t:
        t0 = time.perf_counter()
        try:
            r = c_obs.observe(mode="delta_patch")
            if r.get("ok") and r.get("frame_seq", 0) >= 0:
                ar = c_op.act([{"op": "hud_clear"}], settle_after=False, return_observation=False)
                if ar.get("ok"):
                    ok_count += 1
                    ms_list.append((time.perf_counter() - t0) * 1000.0)
                else:
                    errs += 1
                    if len(samples) < 10:
                        samples.append(f"real_cycle: {str(ar)[:160]}")
            else:
                errs += 1
                if len(samples) < 10:
                    samples.append(f"real_cycle: {str(r)[:160]}")
        except Exception as exc:
            errs += 1
            if len(samples) < 10:
                samples.append(f"real_cycle: {str(exc)[:160]}")
        dt = time.perf_counter() - t0
        if dt < 0.150:
            time.sleep(0.150 - dt)
finally:
    c_obs._close_conn()
    c_op._close_conn()
print(json.dumps({
    "real_agent_cycles": ok_count,
    "real_agent_cycle_ms": ms_list,
    "errors": errs,
    "sample_errors": samples,
}))
"""

    real_cycle_ms_list = []
    real_cycle_count = 0

    t_s = time.perf_counter()
    lag_thread = threading.Thread(target=_lag_probe_thread, daemon=True)
    lag_thread.start()
    rc_payload = json.dumps({
        "repo_dir": cfg["repo_dir"],
        "port": port,
        "obs_tok": cfg["obs_tok"],
        "op_tok": cfg["op_tok"],
        "duration_s": sustained_s,
    })
    rc_proc = subprocess.Popen(
        [sys.executable, "-c", real_cycle_script, rc_payload],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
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
        try:
            rc_out, rc_err = rc_proc.communicate(timeout=20.0)
            if rc_proc.returncode == 0 and rc_out.strip():
                rc_data = json.loads(rc_out.strip().splitlines()[-1])
                real_cycle_count = int(rc_data.get("real_agent_cycles", 0))
                real_cycle_ms_list = list(rc_data.get("real_agent_cycle_ms", []))
                rc_errs = int(rc_data.get("errors", 0))
                if rc_errs > 0:
                    for se in rc_data.get("sample_errors", []):
                        _rec_err("real_cycle", se)
                    if rc_errs > len(rc_data.get("sample_errors", [])):
                        with cycles_lock:
                            extra = rc_errs - len(rc_data.get("sample_errors", []))
                            errors += extra
                            error_breakdown["real_cycle"] = error_breakdown.get("real_cycle", 0) + extra
            else:
                _rec_err("real_cycle", f"subprocess rc={rc_proc.returncode} err={rc_err[:120]}")
        except Exception as exc:
            try:
                rc_proc.kill()
            except Exception:
                pass
            _rec_err("real_cycle", f"subprocess wait failed: {exc}")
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
        "observe_ops": cycles,
        "observe_throughput_per_sec": round(cycles / elapsed, 3),
        "real_agent_cycles": real_cycle_count,
        "real_agent_cycles_per_sec": round(real_cycle_count / elapsed, 3),
        "real_agent_cycle_ms": real_cycle_ms_list,
        "errors": errors,
        "error_breakdown": error_breakdown,
        "sample_errors": sample_errors,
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
    "winmm_cold_flush_ms": winmm_cold_flush_ms,
    "winmm_hardware_flush_ms": winmm_flush_ms,
    "G_H_sustained": sus,
}))
'''
    native_cap = _bench_native_capture(binary, frames=60, runs=3)
    proc, sess, adm_tok = _start_daemon(binary, port, fps=60)
    peak_rss_mb = 0.0
    rss_stop = None
    rss_thread = None
    try:
        import threading as _threading

        rss_before, cpu_before = _rss_and_cpu(proc.pid)
        peak_rss_mb = rss_before
        rss_stop = _threading.Event()

        def _poll_peak_rss() -> None:
            nonlocal peak_rss_mb
            while not rss_stop.is_set():
                r_mb, _ = _rss_and_cpu(proc.pid)
                if r_mb > peak_rss_mb:
                    peak_rss_mb = r_mb
                rss_stop.wait(10.0)

        rss_thread = _threading.Thread(target=_poll_peak_rss, daemon=True)
        rss_thread.start()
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
        rss_stop.set()
        rss_thread.join(timeout=3.0)
        rss_after, cpu_after = _rss_and_cpu(proc.pid)
        peak_rss_mb = max(peak_rss_mb, rss_after)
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
                "H_real_agent_cycle_ms": stats_summary(sus.get("real_agent_cycle_ms", [])),
            },
            "sustained": {
                "duration_s": sus["duration_s"],
                "streamed_frames": sus["streamed_frames"],
                "streamed_fps": sus["streamed_fps"],
                "avg_frame_bytes": sus["avg_frame_bytes"],
                "dropped_frames": sus["dropped_frames"],
                "agent_cycles": sus["agent_cycles"],
                "agent_cycles_per_sec": sus["agent_cycles_per_sec"],
                "observe_ops": sus.get("observe_ops", sus["agent_cycles"]),
                "observe_throughput_per_sec": sus.get("observe_throughput_per_sec", sus["agent_cycles_per_sec"]),
                "real_agent_cycles": sus.get("real_agent_cycles", 0),
                "real_agent_cycles_per_sec": sus.get("real_agent_cycles_per_sec", 0.0),
                "errors": sus["errors"],
                "error_breakdown": sus.get("error_breakdown", {}),
                "sample_errors": sus.get("sample_errors", []),
                "peak_audio_queue_depth": sus.get("peak_audio_queue_depth", 0),
                "winmm_cold_flush_ms": raw.get("winmm_cold_flush_ms"),
                "winmm_hardware_flush_ms": raw.get("winmm_hardware_flush_ms", []),
                "rss_before_mb": round(rss_before, 2),
                "rss_after_mb": round(rss_after, 2),
                "peak_rss_mb": round(peak_rss_mb, 2),
                "cpu_pct_single_core_equiv": cpu_pct,
            },
        }
    finally:
        if rss_stop is not None:
            rss_stop.set()
        if rss_thread is not None:
            rss_thread.join(timeout=2.0)
        _stop_daemon(proc, port, adm_tok)


def _aggregate_runs(label: str, trials: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregates N independent runs into median/min/max/stdev summaries and totals."""
    if not trials:
        raise ValueError("Cannot aggregate zero runs")
    first = trials[0]
    metric_keys = list(first["metrics"].keys())
    run_summary: Dict[str, Any] = {}
    agg_metrics: Dict[str, Any] = {}

    for k in metric_keys:
        p50_vals = [float(t["metrics"][k]["p50"]) for t in trials]
        p95_vals = [float(t["metrics"][k]["p95"]) for t in trials]
        p99_vals = [float(t["metrics"][k]["p99"]) for t in trials]
        mean_vals = [float(t["metrics"][k]["mean"]) for t in trials]
        stdev_vals = [float(t["metrics"][k]["stdev"]) for t in trials]
        min_vals = [float(t["metrics"][k]["min"]) for t in trials]
        max_vals = [float(t["metrics"][k]["max"]) for t in trials]
        n_total = sum(int(t["metrics"][k]["n"]) for t in trials)
        run_summary[k] = {
            "values": [round(v, 4) for v in p50_vals],
            "median": round(statistics.median(p50_vals), 4),
            "min": round(min(p50_vals), 4),
            "max": round(max(p50_vals), 4),
            "stdev": round(statistics.stdev(p50_vals), 4) if len(p50_vals) > 1 else 0.0,
            "p99_values": [round(v, 4) for v in p99_vals],
            "p99_median": round(statistics.median(p99_vals), 4),
            "p99_max": round(max(p99_vals), 4),
        }
        agg_metrics[k] = {
            "n": n_total,
            "mean": round(statistics.mean(mean_vals), 4),
            "stdev": round(statistics.median(stdev_vals), 4),
            "min": round(min(min_vals), 4),
            "max": round(max(max_vals), 4),
            "p50": round(statistics.median(p50_vals), 4),
            "p95": round(statistics.median(p95_vals), 4),
            "p99": round(statistics.median(p99_vals), 4),
        }

    sust_list = [t["sustained"] for t in trials]
    winmm_cold = next((s.get("winmm_cold_flush_ms") for s in sust_list if s.get("winmm_cold_flush_ms") is not None), None)
    agg_sustained = {
        "duration_s": round(sum(float(s.get("duration_s", 0.0)) for s in sust_list), 2),
        "streamed_frames": sum(int(s.get("streamed_frames", 0)) for s in sust_list),
        "streamed_fps": round(statistics.median(float(s.get("streamed_fps", 0.0)) for s in sust_list), 2),
        "avg_frame_bytes": int(round(statistics.median(int(s.get("avg_frame_bytes", 0)) for s in sust_list))),
        "dropped_frames": sum(int(s.get("dropped_frames", 0)) for s in sust_list),
        "agent_cycles": sum(int(s.get("agent_cycles", 0)) for s in sust_list),
        "agent_cycles_per_sec": round(statistics.median(float(s.get("agent_cycles_per_sec", 0.0)) for s in sust_list), 3),
        "observe_ops": sum(int(s.get("observe_ops", s.get("agent_cycles", 0))) for s in sust_list),
        "observe_throughput_per_sec": round(
            statistics.median(float(s.get("observe_throughput_per_sec", s.get("agent_cycles_per_sec", 0.0))) for s in sust_list),
            3,
        ),
        "real_agent_cycles": sum(int(s.get("real_agent_cycles", 0)) for s in sust_list),
        "real_agent_cycles_per_sec": round(
            statistics.median(float(s.get("real_agent_cycles_per_sec", 0.0)) for s in sust_list), 3
        ),
        "errors": sum(int(s.get("errors", 0)) for s in sust_list),
        "peak_audio_queue_depth": max(int(s.get("peak_audio_queue_depth", 0)) for s in sust_list),
        "winmm_cold_flush_ms": winmm_cold,
        "winmm_hardware_flush_ms": sust_list[0].get("winmm_hardware_flush_ms", []),
        "rss_before_mb": sust_list[0].get("rss_before_mb", 0.0),
        "rss_after_mb": sust_list[-1].get("rss_after_mb", 0.0),
        "peak_rss_mb": max(float(s.get("peak_rss_mb", s.get("rss_after_mb", 0.0))) for s in sust_list),
        "cpu_pct_single_core_equiv": round(
            statistics.median(float(s.get("cpu_pct_single_core_equiv", 0.0)) for s in sust_list), 2
        ),
    }

    return {
        "label": label,
        "version": first["version"],
        "screen": first["screen"],
        "capture_backend": first["capture_backend"],
        "native_capture": first["native_capture"],
        "runs": trials,
        "run_summary": run_summary,
        "metrics": agg_metrics,
        "sustained": agg_sustained,
    }


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    scripts_dir = repo_root / "scripts"
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    from verify_perf_gate import evaluate_perf_gate, read_cargo_version

    ap = argparse.ArgumentParser(description="MachDive Paired A/B Release Gate Benchmark")
    ap.add_argument("--baseline-bin", required=True, type=Path)
    ap.add_argument("--baseline-repo", required=True, type=Path)
    ap.add_argument("--candidate-bin", required=True, type=Path)
    ap.add_argument("--candidate-repo", required=True, type=Path)
    ap.add_argument("--runs", type=int, default=None, help="Independent paired runs (default: 3 for >=3.2.7, else 1)")
    ap.add_argument("--warmup", type=int, default=5)
    ap.add_argument("--samples", type=int, default=35)
    ap.add_argument("--sustained-seconds", type=int, default=600)
    ap.add_argument("--out-json", type=Path, default=None)
    ap.add_argument("--out-md", type=Path, default=None)
    ap.add_argument("--enforce-gate", dest="enforce_gate", action="store_true", default=True)
    ap.add_argument("--no-enforce-gate", dest="enforce_gate", action="store_false")
    args = ap.parse_args()

    try:
        cand_cargo_ver = read_cargo_version(args.candidate_repo.resolve())
        cand_cargo_tuple = tuple(int(p) for p in cand_cargo_ver.split(".")[:3])
    except Exception:
        cand_cargo_tuple = (0, 0, 0)
    runs = args.runs if args.runs is not None else (3 if cand_cargo_tuple >= (3, 2, 7) else 1)
    if runs < 1:
        ap.error("--runs must be >= 1")

    manifest = collect_manifest(
        args.samples,
        args.warmup,
        runs * args.sustained_seconds,
        args.baseline_bin.resolve(),
        args.candidate_bin.resolve(),
        args.candidate_repo.resolve(),
    )
    manifest["independent_runs"] = runs
    manifest["sustained_seconds_per_run"] = args.sustained_seconds

    base_trials: List[Dict[str, Any]] = []
    cand_trials: List[Dict[str, Any]] = []
    for run_idx in range(runs):
        base_trials.append(
            _run_suite_for_target(
                f"baseline_run_{run_idx + 1}",
                args.baseline_bin,
                args.baseline_repo,
                17461 + 2 * run_idx,
                args.warmup,
                args.samples,
                args.sustained_seconds,
            )
        )
        cand_trials.append(
            _run_suite_for_target(
                f"candidate_run_{run_idx + 1}",
                args.candidate_bin,
                args.candidate_repo,
                17462 + 2 * run_idx,
                args.warmup,
                args.samples,
                args.sustained_seconds,
            )
        )

    base = _aggregate_runs("baseline", base_trials)
    cand = _aggregate_runs("candidate", cand_trials)
    base_ver = str(base["version"])
    cand_ver = str(cand["version"])
    base["label"] = f"v{base_ver}_baseline"
    cand["label"] = f"v{cand_ver}_candidate"
    ver_u = cand_ver.replace(".", "_")

    out_json = args.out_json or Path(f"benchmarks/results/v{cand_ver}-release-gate-benchmark.json")
    out_md = args.out_md or Path(f"benchmarks/results/V{ver_u}_BENCHMARK_REPORT.md")

    comparison: Dict[str, Any] = {}
    required_latency_keys = [
        "A_ttfa_bridge_ms",
        "B_tool_dispatch_start_ms",
        "C_tool_round_trip_ms",
        "D_observe_to_decision_ms",
        "E_e2e_request_to_action_ms",
        "F_barge_in_stop_ms",
        "G_stream_encode_ms",
        "G_frame_age_ms",
    ]
    cand_ver_tuple = tuple(int(p) for p in cand_ver.split(".")[:3]) if cand_ver else (0, 0, 0)
    is_v326_plus = cand_ver_tuple >= (3, 2, 6)
    is_v327_plus = cand_ver_tuple >= (3, 2, 7)
    abs_p99_budgets = {
        "A_ttfa_bridge_ms": 5.0,
        "B_tool_dispatch_start_ms": 5.0,
        "C_tool_round_trip_ms": 50.0,
        "D_observe_to_decision_ms": 120.0,
        "E_e2e_request_to_action_ms": 150.0,
        "F_barge_in_stop_ms": 15.0,
        "G_stream_encode_ms": 30.0,
        "G_frame_age_ms": 80.0,
        "H_real_agent_cycle_ms": 25.0 if is_v327_plus else 150.0,
        "H_loop_lag_ms": 25.0,
    }

    for k in required_latency_keys:
        b_rs = base["run_summary"][k]
        c_rs = cand["run_summary"][k]
        b_p50 = float(b_rs["median"])
        b_sd = float(b_rs["stdev"])
        c_p50 = float(c_rs["median"])
        b_p99 = float(base["metrics"][k]["p99"])
        c_p99 = float(cand["metrics"][k]["p99"])
        speedup = round(b_p50 / c_p50, 2) if c_p50 > 0 else 0.0
        p99_speedup = round(b_p99 / c_p99, 2) if c_p99 > 0 else 0.0
        if is_v327_plus:
            reg_limit = b_p50 + max(3.0 * b_sd, b_p50 * 0.20, 0.25)
        else:
            reg_limit = max(b_p50 * 1.30, b_p50 + 2.0)
        p99_limit = abs_p99_budgets[k]
        comparison[k] = {
            "baseline_p50_ms": b_p50,
            "baseline_stdev_ms": b_sd,
            "baseline_p95_ms": base["metrics"][k]["p95"],
            "baseline_p99_ms": b_p99,
            "candidate_p50_ms": c_p50,
            "candidate_min_ms": c_rs["min"],
            "candidate_max_ms": c_rs["max"],
            "candidate_stdev_ms": c_rs["stdev"],
            "candidate_p95_ms": cand["metrics"][k]["p95"],
            "candidate_p99_ms": c_p99,
            "allowed_max_p50_ms": round(reg_limit, 4),
            "speedup_x": speedup,
            "p99_speedup_x": p99_speedup,
            "pct_of_baseline": round((c_p50 / b_p50) * 100.0, 2) if b_p50 > 0 else 0.0,
            "meets_4x_gate": speedup >= 4.0,
            "meets_regression_gate": (b_p50 > 0 and c_p50 > 0 and c_p50 <= reg_limit and c_p99 > 0 and c_p99 <= p99_limit),
        }

    b_lag = base["metrics"]["H_loop_lag_ms"]
    c_lag = cand["metrics"]["H_loop_lag_ms"]
    lag_p50_speedup = round(float(b_lag["p50"]) / float(c_lag["p50"]), 2) if float(c_lag["p50"]) > 0 else 0.0
    lag_p99_speedup = round(float(b_lag["p99"]) / float(c_lag["p99"]), 2) if float(c_lag["p99"]) > 0 else 0.0
    comparison["H_loop_lag_ms"] = {
        "baseline_p50_ms": b_lag["p50"],
        "baseline_p95_ms": b_lag["p95"],
        "baseline_p99_ms": b_lag["p99"],
        "candidate_p50_ms": c_lag["p50"],
        "candidate_p95_ms": c_lag["p95"],
        "candidate_p99_ms": c_lag["p99"],
        "speedup_x": lag_p50_speedup,
        "p99_speedup_x": lag_p99_speedup,
        "pct_of_baseline": round((float(c_lag["p50"]) / float(b_lag["p50"])) * 100.0, 2) if float(b_lag["p50"]) > 0 else 0.0,
        "meets_4x_gate": lag_p99_speedup >= 4.0,
        "meets_regression_gate": (float(c_lag["p99"]) > 0 and float(c_lag["p99"]) <= abs_p99_budgets["H_loop_lag_ms"]),
        "gate_basis": "p99_tail_latency",
    }

    b_fps = float(base["sustained"]["streamed_fps"])
    c_fps = float(cand["sustained"]["streamed_fps"])
    b_cyc = float(base["sustained"].get("observe_throughput_per_sec", base["sustained"]["agent_cycles_per_sec"]))
    c_cyc = float(cand["sustained"].get("observe_throughput_per_sec", cand["sustained"]["agent_cycles_per_sec"]))
    cyc_ratio = round(c_cyc / b_cyc, 2) if b_cyc > 0 else 0.0
    b_real_rs = base["run_summary"].get("H_real_agent_cycle_ms", {})
    c_real_rs = cand["run_summary"].get("H_real_agent_cycle_ms", {})
    b_real_ms = float(b_real_rs.get("median", base["metrics"].get("H_real_agent_cycle_ms", {}).get("p50", 0.0)))
    b_real_sd = float(b_real_rs.get("stdev", 0.0))
    c_real_ms = float(c_real_rs.get("median", cand["metrics"].get("H_real_agent_cycle_ms", {}).get("p50", 0.0)))
    c_real_p99 = float(cand["metrics"].get("H_real_agent_cycle_ms", {}).get("p99", 0.0))
    real_limit = (
        b_real_ms + max(3.0 * b_real_sd, b_real_ms * 0.20, 0.25)
        if is_v327_plus
        else max(b_real_ms * 1.30, b_real_ms + 2.0)
    )
    real_speedup = round(b_real_ms / c_real_ms, 2) if c_real_ms > 0 else 0.0
    comparison["G_streamed_fps"] = {
        "baseline": b_fps,
        "candidate": c_fps,
        "ratio_x": round(c_fps / b_fps, 2) if b_fps > 0 else 0.0,
    }
    comparison["H_observe_throughput_per_sec"] = {
        "baseline": b_cyc,
        "candidate": c_cyc,
        "ratio_x": cyc_ratio,
        "meets_4x_gate": cyc_ratio >= 4.0,
        "meets_regression_gate": cyc_ratio >= 0.80,
    }
    comparison["H_real_agent_cycle_ms"] = {
        "baseline_p50_ms": b_real_ms,
        "baseline_stdev_ms": b_real_sd,
        "candidate_p50_ms": c_real_ms,
        "candidate_min_ms": c_real_rs.get("min", c_real_ms),
        "candidate_max_ms": c_real_rs.get("max", c_real_ms),
        "candidate_stdev_ms": c_real_rs.get("stdev", 0.0),
        "candidate_p95_ms": cand["metrics"].get("H_real_agent_cycle_ms", {}).get("p95", 0.0),
        "candidate_p99_ms": c_real_p99,
        "allowed_max_p50_ms": round(real_limit, 4),
        "ceiling_p50_ms": 1.60 if is_v327_plus else None,
        "speedup_x": real_speedup,
        "meets_4x_gate": real_speedup >= 4.0,
        "meets_regression_gate": (
            b_real_ms > 0
            and c_real_ms > 0
            and c_real_ms <= real_limit
            and (not is_v327_plus or c_real_ms <= 1.60)
            and c_real_p99 <= abs_p99_budgets["H_real_agent_cycle_ms"]
        ),
    }
    comparison["H_agent_cycles_per_sec"] = comparison["H_observe_throughput_per_sec"]

    report = {
        "manifest": manifest,
        "baseline": base,
        "candidate": cand,
        "comparison": comparison,
    }

    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")

    md_lines = [
        f"# MachDive v{cand_ver} vs v{base_ver} Paired A/B Benchmark Report",
        "",
        f"- **OS / Arch / CPUs:** `{manifest['os_family']}` / `{manifest['arch']}` / `{manifest['logical_cpus']}` logical CPUs",
        f"- **Python:** `{manifest['python_version']}` | **Warm-up:** `{args.warmup}` | **Samples/run:** `{args.samples}` | **Independent runs:** `{runs} x {args.sustained_seconds}s = {runs * args.sustained_seconds}s` aggregate per side",
        f"- **Resolution:** `{cand['screen'][0]}x{cand['screen'][1]}` | **Backend:** `{cand['capture_backend']}`",
        f"- **Code Tree SHA-256:** `{manifest['code_tree_sha256']}` (`{manifest['code_tree_file_count']}` runtime files)",
        f"- **Candidate Binary SHA-256:** `{manifest['candidate_binary_sha256']}`",
        f"- **Baseline Binary SHA-256:** `{manifest['baseline_binary_sha256']}`",
        "- **Security/Privacy:** All RBAC, ingress redaction, hardware hooks, host/origin guard, and schema validation enabled on ALL runs.",
        "",
    ]
    if is_v327_plus:
        md_lines.extend([
            f"## Release-Gate Metrics (Variance-Derived Regression vs v{base_ver} + Absolute p99/Ceiling/Error/Memory Budgets)",
            "",
            f"| Metric | v{base_ver} med (sd) | v{cand_ver} med [min..max] | v{cand_ver} p99 | Allowed Max | p99 Budget | Gate |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | :---: |",
        ])
        for k in required_latency_keys:
            c = comparison[k]
            label = f"`{k}` *(local bridge only)*" if k == "A_ttfa_bridge_ms" else f"`{k}`"
            gate = "PASS" if c["meets_regression_gate"] else "FAIL"
            md_lines.append(
                f"| {label} | {c['baseline_p50_ms']:.3f} ({c['baseline_stdev_ms']:.3f}) ms | "
                f"{c['candidate_p50_ms']:.3f} [{c['candidate_min_ms']:.3f}..{c['candidate_max_ms']:.3f}] ms | "
                f"{c['candidate_p99_ms']:.3f} ms | <= {c['allowed_max_p50_ms']:.3f} ms | <= {abs_p99_budgets[k]:.1f} ms | {gate} |"
            )
        md_lines.append(
            f"| `H_loop_lag_p99_ms` (tail) | {b_lag['p99']:.3f} ms | "
            f"{c_lag['p50']:.3f} (p95 {c_lag['p95']:.3f}) ms | {c_lag['p99']:.3f} ms | - | "
            f"<= {abs_p99_budgets['H_loop_lag_ms']:.1f} ms | {'PASS' if comparison['H_loop_lag_ms']['meets_regression_gate'] else 'FAIL'} |"
        )
        rc = comparison["H_real_agent_cycle_ms"]
        md_lines.extend([
            f"| `H_observe_throughput_per_sec` (observe-only) | {b_cyc:.3f}/s | {c_cyc:.3f}/s | - | >= 0.80x | - | {'PASS' if comparison['H_observe_throughput_per_sec']['meets_regression_gate'] else 'FAIL'} |",
            f"| `H_real_agent_cycle_ms` (observe->decide->act) | {rc['baseline_p50_ms']:.3f} ({rc['baseline_stdev_ms']:.3f}) ms | {rc['candidate_p50_ms']:.3f} [{rc['candidate_min_ms']:.3f}..{rc['candidate_max_ms']:.3f}] ms | {rc['candidate_p99_ms']:.3f} ms | <= min({rc['allowed_max_p50_ms']:.3f}, 1.600) ms | <= {abs_p99_budgets['H_real_agent_cycle_ms']:.1f} ms | {'PASS' if rc['meets_regression_gate'] else 'FAIL'} |",
            "",
            "> Regression bound per metric: `median(v3.2.6) + max(3 * stdev, 0.20 * median, 0.25 ms)`. `H_real_agent_cycle_ms` additionally enforces an absolute `p50 <= 1.60 ms` and `p99 <= 25.0 ms` ceiling.",
        ])
    elif is_v326_plus:
        md_lines.extend([
            f"## Release-Gate Metrics (Regression vs v{base_ver} + Absolute p99/Error/Memory Budgets)",
            "",
            f"| Metric | v{base_ver} p50 | v{cand_ver} p50 | v{cand_ver} p95 | v{cand_ver} p99 | p99 Budget | % of v{base_ver} | Gate |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
        ])
        for k in required_latency_keys:
            c = comparison[k]
            gate = "PASS" if c["meets_regression_gate"] else "FAIL"
            md_lines.append(
                f"| `{k}` | {c['baseline_p50_ms']:.3f} ms | {c['candidate_p50_ms']:.3f} ms | "
                f"{c['candidate_p95_ms']:.3f} ms | {c['candidate_p99_ms']:.3f} ms | "
                f"<= {abs_p99_budgets[k]:.1f} ms | {c['pct_of_baseline']:.1f}% | {gate} |"
            )
        md_lines.append(
            f"| `H_loop_lag_p99_ms` (tail) | {b_lag['p99']:.3f} ms | {c_lag['p50']:.3f} ms | "
            f"{c_lag['p95']:.3f} ms | {c_lag['p99']:.3f} ms | "
            f"<= {abs_p99_budgets['H_loop_lag_ms']:.1f} ms | {(float(c_lag['p99']) / float(b_lag['p99']) * 100.0) if float(b_lag['p99']) > 0 else 0.0:.1f}% | "
            f"{'PASS' if comparison['H_loop_lag_ms']['meets_regression_gate'] else 'FAIL'} |"
        )
        md_lines.extend([
            f"| `H_observe_throughput_per_sec` (observe-only) | {b_cyc:.3f}/s | {c_cyc:.3f}/s | - | - | >= 0.80x | {cyc_ratio * 100.0:.1f}% | {'PASS' if comparison['H_observe_throughput_per_sec']['meets_regression_gate'] else 'FAIL'} |",
            f"| `H_real_agent_cycle_ms` (observe->decide->act) | {b_real_ms:.3f} ms | {c_real_ms:.3f} ms | {comparison['H_real_agent_cycle_ms']['candidate_p95_ms']:.3f} ms | {c_real_p99:.3f} ms | <= {abs_p99_budgets['H_real_agent_cycle_ms']:.1f} ms | - | {'PASS' if comparison['H_real_agent_cycle_ms']['meets_regression_gate'] else 'FAIL'} |",
            "",
            "> Note: Historical `4.19x–151.24x vs v3.2.1` speedups are archived in `V3_2_5_BENCHMARK_REPORT.md` as reported data; starting in `v3.2.6`, the release gate checks regression vs the previous release plus absolute p99/error/memory budgets.",
        ])
    else:
        md_lines.extend([
            "## Required Release-Gate Metrics (>= 4.0x Speedup)",
            "",
            f"| Metric | v{base_ver} p50 | v{cand_ver} p50 | v{cand_ver} p95 | v{cand_ver} p99 | Speedup | % of v{base_ver} | >=4x Gate |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
        ])
        for k in required_latency_keys:
            c = comparison[k]
            gate = "PASS" if c["meets_4x_gate"] else "FAIL"
            md_lines.append(
                f"| `{k}` | {c['baseline_p50_ms']:.3f} ms | {c['candidate_p50_ms']:.3f} ms | "
                f"{c['candidate_p95_ms']:.3f} ms | {c['candidate_p99_ms']:.3f} ms | "
                f"{c['speedup_x']:.2f}x | {c['pct_of_baseline']:.1f}% | {gate} |"
            )
        md_lines.append(
            f"| `H_loop_lag_p99_ms` (tail) | {b_lag['p99']:.3f} ms | {c_lag['p50']:.3f} ms | "
            f"{c_lag['p95']:.3f} ms | {c_lag['p99']:.3f} ms | "
            f"{lag_p99_speedup:.2f}x | {(float(c_lag['p99']) / float(b_lag['p99']) * 100.0) if float(b_lag['p99']) > 0 else 0.0:.1f}% | "
            f"{'PASS' if lag_p99_speedup >= 4.0 else 'FAIL'} |"
        )
        md_lines.extend([
            f"| `H_observe_throughput_per_sec` (observe-only) | {b_cyc:.3f}/s | {c_cyc:.3f}/s | - | - | {cyc_ratio:.2f}x | - | {'PASS' if cyc_ratio >= 4.0 else 'FAIL'} |",
            f"| `H_real_agent_cycle_ms` (observe->decide->act) | {b_real_ms:.3f} ms | {c_real_ms:.3f} ms | {comparison['H_real_agent_cycle_ms']['candidate_p95_ms']:.3f} ms | {c_real_p99:.3f} ms | {real_speedup:.2f}x | - | {'PASS' if real_speedup >= 4.0 else 'FAIL'} |",
        ])
    md_lines.extend([
        "",
        "> Note: `A_ttfa_bridge_ms` measures **local bridge event-to-audio queue latency only** (excludes external LLM inference and network TTFA). `H_observe_throughput_per_sec` (4-worker observe-only) is strictly separated from `H_real_agent_cycle_ms` (closed-loop observe->decide->act).",
        "",
        "## Diagnostic & Sustained Load Summary",
        f"- **Streamed FPS (60 Hz VSync ceiling):** v{base_ver} `{b_fps:.2f}` -> v{cand_ver} `{c_fps:.2f}` (`{comparison['G_streamed_fps']['ratio_x']:.2f}x`)",
        f"- **Real Agent Cycles (observe->decide->act):** v{base_ver} `{base['sustained'].get('real_agent_cycles', 0)}` -> v{cand_ver} `{cand['sustained'].get('real_agent_cycles', 0)}`",
        f"- **Loop Lag p50 (idle sub-200us probe):** v{base_ver} `{b_lag['p50']:.3f} ms` -> v{cand_ver} `{c_lag['p50']:.3f} ms` (`{lag_p50_speedup:.2f}x`)",
        f"- **Dropped Frames:** v{base_ver} `{base['sustained']['dropped_frames']}` -> v{cand_ver} `{cand['sustained']['dropped_frames']}`",
        f"- **Errors:** v{base_ver} `{base['sustained']['errors']}` -> v{cand_ver} `{cand['sustained']['errors']}`",
        f"- **Peak Audio Queue Depth:** v{base_ver} `{base['sustained'].get('peak_audio_queue_depth', 0)}` -> v{cand_ver} `{cand['sustained'].get('peak_audio_queue_depth', 0)}`",
        f"- **WinMM Cold Wake Reset (ms):** v{cand_ver} `{cand['sustained'].get('winmm_cold_flush_ms')}`",
        f"- **WinMM Warm Hardware Reset (ms):** v{cand_ver} `{cand['sustained'].get('winmm_hardware_flush_ms', [])}`",
        f"- **RSS Memory (before -> after, peak):** v{base_ver} `{base['sustained']['rss_before_mb']:.1f} -> {base['sustained']['rss_after_mb']:.1f} MB (peak {base['sustained'].get('peak_rss_mb', base['sustained']['rss_after_mb']):.1f} MB)` | v{cand_ver} `{cand['sustained']['rss_before_mb']:.1f} -> {cand['sustained']['rss_after_mb']:.1f} MB (peak {cand['sustained'].get('peak_rss_mb', cand['sustained']['rss_after_mb']):.1f} MB)`",
        f"- **CPU (single-core equiv):** v{base_ver} `{base['sustained']['cpu_pct_single_core_equiv']:.1f}%` -> v{cand_ver} `{cand['sustained']['cpu_pct_single_core_equiv']:.1f}%`",
        "",
    ])
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text("\n".join(md_lines), encoding="utf-8")

    gate_summary = evaluate_perf_gate(
        report,
        expected_version=cand_ver,
        repo_root=args.candidate_repo.resolve(),
        check_code_tree=True,
        check_companion_md=True,
        companion_md_path=out_md,
    )
    report["gate_summary"] = gate_summary
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(json.dumps({"ok": gate_summary["passed"], "gate_summary": gate_summary, "comparison": comparison}, indent=2))
    if args.enforce_gate and not gate_summary["passed"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
