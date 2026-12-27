"""Regression tests for MachDive v3.2.4 privacy stream closure and mechanical release-gate enforcement."""

from __future__ import annotations

import asyncio
import copy
import http.client
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "scripts"))

import verify_perf_gate  # noqa: E402
from machdive import MachDiveClient  # noqa: E402
from machdive.client import find_native_binary, session_file_path  # noqa: E402
from machdive.fallback_daemon import FallbackState  # noqa: E402


def _make_synthetic_valid_report(expected_version: str, repo_root: Path) -> tuple[dict, str]:
    tree_sha, tree_count = verify_perf_gate.compute_code_tree_sha256(repo_root)
    report = {
        "manifest": {
            "os_family": "windows",
            "arch": "AMD64",
            "logical_cpus": 8,
            "python_version": "3.13.7",
            "warmup_iterations": 5,
            "samples_per_metric": 35,
            "sustained_load_seconds": 600,
            "code_tree_sha256": tree_sha,
            "code_tree_file_count": tree_count,
            "baseline_binary_sha256": "a" * 64,
            "candidate_binary_sha256": "b" * 64,
            "security_enabled": {
                "rbac": True,
                "privacy_ingress_redaction": True,
                "hardware_hooks": True,
                "host_origin_guard": True,
                "strict_schema_validation": True,
            },
            "metric_definitions": {
                "A_ttfa_bridge_ms": "local_bridge_dispatch_to_audio_queue_only",
                "H_observe_throughput_per_sec": "observe_only_4_worker_throughput",
                "H_real_agent_cycle_ms": "closed_loop_observe_decide_act_latency_ms",
            },
        },
        "baseline": {
            "label": "v3.2.1_baseline",
            "version": "3.2.1",
            "screen": [1920, 1080],
            "capture_backend": "wgc_gpu_60fps",
            "metrics": {
                "A_ttfa_bridge_ms": {"n": 35, "p50": 2.4, "p95": 2.9, "p99": 3.1},
                "B_tool_dispatch_start_ms": {"n": 35, "p50": 3.1, "p95": 4.0, "p99": 4.4},
                "C_tool_round_trip_ms": {"n": 35, "p50": 3.5, "p95": 4.3, "p99": 4.5},
                "D_observe_to_decision_ms": {"n": 35, "p50": 19.5, "p95": 20.9, "p99": 30.2},
                "E_e2e_request_to_action_ms": {"n": 35, "p50": 17.8, "p95": 18.8, "p99": 20.0},
                "F_barge_in_stop_ms": {"n": 35, "p50": 3.7, "p95": 7.6, "p99": 9.7},
                "G_stream_encode_ms": {"n": 30000, "p50": 10.3, "p95": 13.0, "p99": 15.8},
                "G_frame_age_ms": {"n": 30000, "p50": 14.0, "p95": 30.0, "p99": 32.0},
                "H_loop_lag_ms": {"n": 100000, "p50": 0.14, "p95": 2.05, "p99": 4.02},
                "H_real_agent_cycle_ms": {"n": 1000, "p50": 20.0, "p95": 25.0, "p99": 30.0},
            },
            "sustained": {
                "duration_s": 600.02,
                "streamed_frames": 23730,
                "streamed_fps": 39.55,
                "dropped_frames": 177,
                "agent_cycles": 72119,
                "agent_cycles_per_sec": 120.19,
                "observe_throughput_per_sec": 120.19,
                "real_agent_cycles": 1000,
                "errors": 269773,
                "peak_audio_queue_depth": 32407,
            },
        },
        "candidate": {
            "label": f"v{expected_version}_candidate",
            "version": expected_version,
            "screen": [1920, 1080],
            "capture_backend": "wgc_gpu_60fps",
            "metrics": {
                "A_ttfa_bridge_ms": {"n": 35, "p50": 0.09, "p95": 0.14, "p99": 0.16},
                "B_tool_dispatch_start_ms": {"n": 35, "p50": 0.05, "p95": 0.09, "p99": 0.13},
                "C_tool_round_trip_ms": {"n": 35, "p50": 0.50, "p95": 0.62, "p99": 0.66},
                "D_observe_to_decision_ms": {"n": 35, "p50": 3.75, "p95": 4.54, "p99": 5.59},
                "E_e2e_request_to_action_ms": {"n": 35, "p50": 3.72, "p95": 4.62, "p99": 4.80},
                "F_barge_in_stop_ms": {"n": 35, "p50": 0.03, "p95": 0.05, "p99": 0.07},
                "G_stream_encode_ms": {"n": 30000, "p50": 1.91, "p95": 2.90, "p99": 3.35},
                "G_frame_age_ms": {"n": 30000, "p50": 3.0, "p95": 20.0, "p99": 21.0},
                "H_loop_lag_ms": {"n": 100000, "p50": 0.15, "p95": 0.57, "p99": 0.94},
                "H_real_agent_cycle_ms": {"n": 5000, "p50": 3.5, "p95": 4.8, "p99": 6.0},
            },
            "sustained": {
                "duration_s": 600.02,
                "streamed_frames": 27136,
                "streamed_fps": 45.23,
                "dropped_frames": 5,
                "agent_cycles": 437269,
                "agent_cycles_per_sec": 728.76,
                "observe_throughput_per_sec": 728.76,
                "real_agent_cycles": 5000,
                "errors": 0,
                "peak_audio_queue_depth": 512,
            },
        },
        "comparison": {},
    }
    md = (
        f"# MachDive v{expected_version} vs v3.2.1 Paired A/B Benchmark Report\n\n"
        f"- **Code Tree SHA-256:** `{tree_sha}`\n"
    )
    return report, md


class TestV324PerfGateEnforcement(unittest.TestCase):
    def test_code_tree_sha256_is_deterministic_and_sensitive_to_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text('[workspace]\nversion = "3.2.4"\n', encoding="utf-8")
            (root / "crates" / "demo" / "src").mkdir(parents=True)
            src = root / "crates" / "demo" / "src" / "lib.rs"
            src.write_bytes(b"pub fn x() -> u32 { 1 }\r\n")
            sha_crlf, cnt1 = verify_perf_gate.compute_code_tree_sha256(root)

            src.write_bytes(b"pub fn x() -> u32 { 1 }\n")
            sha_lf, cnt2 = verify_perf_gate.compute_code_tree_sha256(root)
            self.assertEqual(sha_crlf, sha_lf, "CRLF and LF must hash identically across OSes")
            self.assertEqual(cnt1, cnt2)

            src.write_bytes(b"pub fn x() -> u32 { 2 }\n")
            sha_changed, _ = verify_perf_gate.compute_code_tree_sha256(root)
            self.assertNotEqual(sha_lf, sha_changed)

    def test_valid_evidence_passes_and_all_tamper_cases_fail_closed(self) -> None:
        # Verifies the legacy v3.2.4/v3.2.5 >=4x-vs-v3.2.1 tamper-detection contract.
        ver = "3.2.5"
        base_report, md_text = _make_synthetic_valid_report(ver, ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            md_path = Path(tmp) / "REPORT.md"
            md_path.write_text(md_text, encoding="utf-8")

            ok_res = verify_perf_gate.evaluate_perf_gate(
                base_report, ver, ROOT, check_code_tree=True, check_companion_md=True, companion_md_path=md_path
            )
            self.assertTrue(ok_res["passed"], f"Expected PASS, got failed={ok_res['failed_checks']}")

            # 1. Mismatched code_tree_sha256
            tampered = copy.deepcopy(base_report)
            tampered["manifest"]["code_tree_sha256"] = "0" * 64
            r = verify_perf_gate.evaluate_perf_gate(tampered, ver, ROOT, companion_md_path=md_path)
            self.assertFalse(r["passed"])
            self.assertTrue(any("code_tree_sha256" in f for f in r["failed_checks"]))

            # 2. Candidate version mismatch
            tampered = copy.deepcopy(base_report)
            tampered["candidate"]["version"] = "3.2.2"
            r = verify_perf_gate.evaluate_perf_gate(tampered, ver, ROOT, companion_md_path=md_path)
            self.assertFalse(r["passed"])
            self.assertTrue(any("candidate_version" in f for f in r["failed_checks"]))

            # 3. Short sustained duration (< 600s)
            tampered = copy.deepcopy(base_report)
            tampered["manifest"]["sustained_load_seconds"] = 30
            r = verify_perf_gate.evaluate_perf_gate(tampered, ver, ROOT, companion_md_path=md_path)
            self.assertFalse(r["passed"])
            self.assertTrue(any("sustained_load_seconds" in f for f in r["failed_checks"]))

            # 4. Too few samples (< 30)
            tampered = copy.deepcopy(base_report)
            tampered["manifest"]["samples_per_metric"] = 29
            r = verify_perf_gate.evaluate_perf_gate(tampered, ver, ROOT, companion_md_path=md_path)
            self.assertFalse(r["passed"])
            self.assertTrue(any("samples_per_metric" in f for f in r["failed_checks"]))

            # 5. Disabled security flag
            tampered = copy.deepcopy(base_report)
            tampered["manifest"]["security_enabled"]["privacy_ingress_redaction"] = False
            r = verify_perf_gate.evaluate_perf_gate(tampered, ver, ROOT, companion_md_path=md_path)
            self.assertFalse(r["passed"])
            self.assertTrue(any("security_enabled_all" in f for f in r["failed_checks"]))

            # 6. Forged meets_4x_gate=True with raw metric below 4.0x (3.5x)
            tampered = copy.deepcopy(base_report)
            tampered["candidate"]["metrics"]["C_tool_round_trip_ms"]["p50"] = 1.0
            tampered["comparison"] = {"C_tool_round_trip_ms": {"meets_4x_gate": True, "speedup_x": 99.0}}
            r = verify_perf_gate.evaluate_perf_gate(tampered, ver, ROOT, companion_md_path=md_path)
            self.assertFalse(r["passed"])
            self.assertTrue(any("gate_C_tool_round_trip_ms" in f for f in r["failed_checks"]))

            # 7. Tail loop lag p99 regression below 4.0x
            tampered = copy.deepcopy(base_report)
            tampered["candidate"]["metrics"]["H_loop_lag_ms"]["p99"] = 1.2
            r = verify_perf_gate.evaluate_perf_gate(tampered, ver, ROOT, companion_md_path=md_path)
            self.assertFalse(r["passed"])
            self.assertTrue(any("gate_H_loop_lag_p99_ms" in f for f in r["failed_checks"]))

            # 8. Sustained errors > 0 or audio queue overflow
            tampered = copy.deepcopy(base_report)
            tampered["candidate"]["sustained"]["errors"] = 1
            tampered["candidate"]["sustained"]["peak_audio_queue_depth"] = 513
            r = verify_perf_gate.evaluate_perf_gate(tampered, ver, ROOT, companion_md_path=md_path)
            self.assertFalse(r["passed"])
            self.assertTrue(any("sustained_zero_errors" in f for f in r["failed_checks"]))
            self.assertTrue(any("sustained_audio_queue_bounded" in f for f in r["failed_checks"]))

            # 9. Personal path leak detection
            tampered = copy.deepcopy(base_report)
            tampered["manifest"]["notes"] = "C:\\Users\\example\\leak"
            r = verify_perf_gate.evaluate_perf_gate(tampered, ver, ROOT, companion_md_path=md_path)
            self.assertFalse(r["passed"])
            self.assertTrue(any("hygiene_json" in f for f in r["failed_checks"]))

    def test_python_fallback_policy_epoch_and_purge_invariants(self) -> None:
        st = FallbackState(port=17490, fps=15)
        st.last_jpeg = b"fake-jpeg"
        st.last_jpeg_epoch = st.policy_epoch
        ep_before = st.policy_epoch
        with st.lock:
            st.blocklist.append("vault")
            st.policy_epoch += 1
            st.last_jpeg = b""
            st.last_jpeg_epoch = 0
        self.assertGreater(st.policy_epoch, ep_before)
        self.assertEqual(st.last_jpeg, b"")
        self.assertNotEqual(st.last_jpeg_epoch, st.policy_epoch)


class TestV324LivePrivacyStream(unittest.TestCase):
    @staticmethod
    def _spawn_daemon(port: int) -> tuple[subprocess.Popen[bytes], dict, str]:
        native = find_native_binary()
        if not native:
            raise unittest.SkipTest("Native release binary required for v3.2.4 live privacy stream tests")
        adm_tok = secrets.token_hex(32)
        env = os.environ.copy()
        env["MACHDIVE_ADMIN_TOKEN"] = adm_tok
        proc = subprocess.Popen(
            [str(native), "daemon", "--port", str(port), "--fps", "30", "--idle-stop-secs", "0"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        sp = session_file_path()
        deadline = time.monotonic() + 10.0
        sess = None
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
            raise AssertionError(f"Daemon failed to start on port {port}")
        return proc, sess, adm_tok

    @staticmethod
    def _stop_daemon(proc: subprocess.Popen[bytes], port: int, adm_tok: str) -> None:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
            conn.request(
                "POST",
                "/stop",
                body=b"{}",
                headers={"Authorization": f"Bearer {adm_tok}", "Content-Type": "application/json"},
            )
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

    def test_ws_live_policy_transition_epoch_monotonic_and_no_unannounced_binary(self) -> None:
        import websockets

        port = 17454
        proc, sess, adm_tok = self._spawn_daemon(port)
        obs = MachDiveClient(port=port, fps=30, role="observer", token=sess["tokens"]["observer"], auto_start=False)
        adm = MachDiveClient(port=port, fps=30, role="admin", token=adm_tok, auto_start=False)
        try:
            ws_url = obs.ws_live_url(frames=True, fps=30, mode="stream")
            ws_headers = obs.ws_auth_headers()

            async def _run() -> None:
                epochs: list[int] = []
                got_frame_after_transition = False
                expecting_binary = False
                last_epoch = 0

                async with websockets.connect(ws_url, additional_headers=ws_headers, max_size=8 * 1024 * 1024) as ws:
                    # Wait for at least one valid frame on initial epoch.
                    deadline = time.monotonic() + 3.0
                    initial_bin = 0
                    while time.monotonic() < deadline and initial_bin < 1:
                        msg = await asyncio.wait_for(ws.recv(), timeout=1.0)
                        if isinstance(msg, bytes):
                            self.assertTrue(expecting_binary, "Binary frame arrived without frame_available=true telemetry")
                            initial_bin += 1
                            expecting_binary = False
                        else:
                            d = json.loads(msg)
                            if "policy_epoch" in d:
                                ep = int(d["policy_epoch"])
                                self.assertGreaterEqual(ep, last_epoch, "policy_epoch regressed on /ws/live")
                                last_epoch = ep
                                epochs.append(ep)
                            expecting_binary = bool(d.get("frame_available", False))
                    self.assertGreaterEqual(initial_bin, 1, "Expected initial binary frame on /ws/live")
                    ep_start = last_epoch

                    # Trigger 5 rapid policy transitions while consuming /ws/live continuously.
                    def _mutate() -> None:
                        for i in range(5):
                            adm.safety(action="add_blocklist", blocklist=[f"v324_priv_{i}"])
                            time.sleep(0.06)

                    mt = threading.Thread(target=_mutate, daemon=True)
                    mt.start()
                    post_deadline = time.monotonic() + 3.5
                    while time.monotonic() < post_deadline:
                        try:
                            msg = await asyncio.wait_for(ws.recv(), timeout=0.4)
                        except asyncio.TimeoutError:
                            if not mt.is_alive() and got_frame_after_transition:
                                break
                            continue
                        if isinstance(msg, bytes):
                            self.assertTrue(
                                expecting_binary,
                                "Binary frame leaked after frame_available=false or privacy suppression",
                            )
                            expecting_binary = False
                            if last_epoch > ep_start:
                                got_frame_after_transition = True
                        else:
                            d = json.loads(msg)
                            if "policy_epoch" in d:
                                ep = int(d["policy_epoch"])
                                self.assertGreaterEqual(ep, last_epoch, "policy_epoch regressed during transitions")
                                last_epoch = ep
                                epochs.append(ep)
                            if d.get("privacy_healthy") is False or not d.get("frame_available", False):
                                expecting_binary = False
                            else:
                                expecting_binary = True
                    mt.join(timeout=2.0)

                    self.assertGreaterEqual(last_epoch, ep_start + 5, f"Expected epoch to advance by >=5, got {ep_start} -> {last_epoch}")
                    self.assertTrue(got_frame_after_transition, "Stream did not resume valid frames on updated policy_epoch")

            asyncio.run(_run())
        finally:
            obs._close_conn()
            adm._close_conn()
            self._stop_daemon(proc, port, adm_tok)

    def test_mjpeg_non_replay_headers_and_revocation_closes_live_streams(self) -> None:
        import websockets

        port = 17455
        proc, sess, adm_tok = self._spawn_daemon(port)
        obs = MachDiveClient(port=port, fps=30, role="observer", token=sess["tokens"]["observer"], auto_start=False)
        adm = MachDiveClient(port=port, fps=30, role="admin", token=adm_tok, auto_start=False)
        try:
            mjpeg_done = threading.Event()
            seen_seqs: list[int] = []
            seen_epochs: list[int] = []
            mjpeg_errors: list[str] = []

            def _read_mjpeg() -> None:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4.0)
                try:
                    conn.request(
                        "GET",
                        "/stream/mjpeg?fps=30",
                        headers={"Authorization": f"Bearer {sess['tokens']['observer']}"},
                    )
                    resp = conn.getresponse()
                    if resp.status != 200:
                        mjpeg_errors.append(f"HTTP {resp.status}")
                        return
                    buf = bytearray()
                    while len(seen_seqs) < 40:
                        chunk = resp.read1(16384)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        while True:
                            hdr_end = buf.find(b"\r\n\r\n")
                            if hdr_end < 0:
                                break
                            hdr_text = bytes(buf[:hdr_end]).decode("latin-1")
                            cl = 0
                            ep = None
                            sq = None
                            for line in hdr_text.splitlines():
                                low = line.lower()
                                if low.startswith("content-length:"):
                                    cl = int(line.split(":", 1)[1].strip())
                                elif low.startswith("x-machdive-policy-epoch:"):
                                    ep = int(line.split(":", 1)[1].strip())
                                elif low.startswith("x-machdive-frame-seq:"):
                                    sq = int(line.split(":", 1)[1].strip())
                            total_len = hdr_end + 4 + cl + 2
                            if len(buf) < total_len:
                                break
                            del buf[:total_len]
                            if sq is not None and ep is not None:
                                seen_seqs.append(sq)
                                seen_epochs.append(ep)
                except Exception as exc:
                    mjpeg_errors.append(str(exc))
                finally:
                    conn.close()
                    mjpeg_done.set()

            mt = threading.Thread(target=_read_mjpeg, daemon=True)
            mt.start()

            ws_url = obs.ws_live_url(frames=True, fps=30, mode="stream")
            ws_headers = obs.ws_auth_headers()

            async def _run_revoke() -> float:
                async with websockets.connect(ws_url, additional_headers=ws_headers, max_size=8 * 1024 * 1024) as ws:
                    # Wait briefly until MJPEG gets at least 1 valid frame with headers.
                    t_wait = time.monotonic() + 3.0
                    while time.monotonic() < t_wait and len(seen_seqs) < 1:
                        await asyncio.sleep(0.03)
                    self.assertGreaterEqual(len(seen_seqs), 1, f"Expected MJPEG frames, errors={mjpeg_errors}")

                    # Revoke session while BOTH /stream/mjpeg and /ws/live are active.
                    t_rev = time.monotonic()
                    adm._request("POST", "/session/revoke", {})

                    # /ws/live must close promptly with session_revoked (1008) or connection close.
                    closed_ws = False
                    while time.monotonic() - t_rev < 2.0:
                        try:
                            await asyncio.wait_for(ws.recv(), timeout=0.5)
                        except websockets.ConnectionClosed:
                            closed_ws = True
                            break
                        except asyncio.TimeoutError:
                            continue
                    self.assertTrue(closed_ws, "/ws/live did not close promptly after /session/revoke")
                    return time.monotonic() - t_rev

            ws_close_s = asyncio.run(_run_revoke())
            self.assertLess(ws_close_s, 2.0)
            self.assertTrue(mjpeg_done.wait(timeout=2.0), "/stream/mjpeg did not close promptly after /session/revoke")

            # Verify no stale sequence replay within the same epoch.
            for idx in range(1, len(seen_seqs)):
                if seen_epochs[idx] == seen_epochs[idx - 1]:
                    self.assertNotEqual(
                        seen_seqs[idx],
                        seen_seqs[idx - 1],
                        f"MJPEG replayed duplicate frame seq {seen_seqs[idx]} in epoch {seen_epochs[idx]}",
                    )
        finally:
            obs._close_conn()
            adm._close_conn()
            self._stop_daemon(proc, port, adm_tok)


if __name__ == "__main__":
    unittest.main()
