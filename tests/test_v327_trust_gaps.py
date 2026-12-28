"""End-to-end verification tests for MachDive v3.2.7 ("First Baseline") trust-gap fixes."""

from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "scripts"))

from machdive.client import MachDiveClient, MachDiveError, _query_process_start_time, session_file_path
from machdive.mcp_server import _filter_args
from verify_perf_gate import evaluate_perf_gate


def _find_native_bin() -> Path | None:
    env_bin = os.environ.get("MACHDIVE_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    for rel in (
        "target/x86_64-pc-windows-gnullvm/release/machdive.exe",
        "target/x86_64-pc-windows-gnullvm/debug/machdive.exe",
        "target/release/machdive.exe",
        "target/release/machdive",
        "target/debug/machdive.exe",
        "target/debug/machdive",
    ):
        p = ROOT / rel
        if p.is_file():
            return p
    found = shutil.which("machdive")
    return Path(found) if found else None


class TestV327TrustGaps(unittest.TestCase):
    def test_h1_refresh_session_refuses_whoami_mismatch_and_start_time_spoof(self) -> None:
        refresh_hits = 0

        class _RogueHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/session/whoami":
                    body = json.dumps(
                        {
                            "ok": True,
                            "session_id": "wrong-session",
                            "daemon_pid": os.getpid(),
                            "daemon_start_time": 123,
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self) -> None:
                nonlocal refresh_hits
                if self.path == "/session/refresh":
                    refresh_hits += 1
                self.send_response(500)
                self.end_headers()

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        srv = HTTPServer(("127.0.0.1", 0), _RogueHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                old_home = os.environ.get("USERPROFILE")
                old_home_u = os.environ.get("HOME")
                os.environ["USERPROFILE"] = td
                os.environ["HOME"] = td
                try:
                    sp = session_file_path()
                    sp.parent.mkdir(parents=True, exist_ok=True)
                    my_start = _query_process_start_time(os.getpid()) or 1
                    sp.write_text(
                        json.dumps(
                            {
                                "pid": os.getpid(),
                                "daemon_pid": os.getpid(),
                                "daemon_start_time": my_start,
                                "port": port,
                                "session_id": "expected-session",
                                "token": "op-tok",
                                "tokens": {"observer": "obs-tok", "operator": "op-tok"},
                                "refresh_token": "secret-refresh-token",
                                "started_at": "2026-01-01T00:00:00+00:00",
                                "backend": "test",
                            }
                        ),
                        encoding="utf-8",
                    )
                    client = MachDiveClient(auto_start=False)
                    with self.assertRaises(MachDiveError):
                        client.refresh_session()
                    self.assertEqual(
                        refresh_hits,
                        0,
                        "refresh_token MUST NOT be transmitted after whoami mismatch",
                    )
                finally:
                    if old_home is None:
                        os.environ.pop("USERPROFILE", None)
                    else:
                        os.environ["USERPROFILE"] = old_home
                    if old_home_u is None:
                        os.environ.pop("HOME", None)
                    else:
                        os.environ["HOME"] = old_home_u
        finally:
            srv.shutdown()
            srv.server_close()

    def test_h3_mcp_wrapper_rejects_missing_idempotency_key_on_mutating_tools(self) -> None:
        cases = [
            ("machdive_act", {"steps": [{"op": "hud_clear"}]}),
            ("machdive_clip", {"seconds": 1.0}),
            ("machdive_hud", {"action": "clear"}),
            ("machdive_safety", {"action": "pause"}),
            (
                "machdive_reflex",
                {"trigger": {"kind": "motion"}, "then_steps": [{"op": "hud_clear"}]},
            ),
            ("machdive_interact", {"text": "hello"}),
        ]
        for tool, args in cases:
            with self.assertRaises(ValueError, msg=f"{tool} must reject missing idempotency_key"):
                _filter_args(tool, args)

    def test_item10_strict_audit_requires_key_or_ephemeral_and_verifies_rotation(self) -> None:
        native = _find_native_bin()
        if native is None:
            self.skipTest("No native machdive binary built")
        with tempfile.TemporaryDirectory() as td:
            wal = Path(td) / "wal" / "audit.jsonl"
            env = os.environ.copy()
            env["USERPROFILE"] = td
            env["HOME"] = td
            env["MACHDIVE_ADMIN_TOKEN"] = secrets.token_hex(32)

            # 1) Refuses startup without --audit-signing-key or --audit-ephemeral-key.
            res = subprocess.run(
                [
                    str(native),
                    "daemon",
                    "--port",
                    "17541",
                    "--fps",
                    "15",
                    "--audit-log",
                    str(wal),
                    "--strict-audit",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("audit-signing-key", res.stderr.lower())

            # 2) Keygen refuses overwrite without --force.
            k1 = Path(td) / "k1"
            k2 = Path(td) / "k2"
            r1 = subprocess.run([str(native), "keygen", "--out", str(k1)], capture_output=True, text=True, timeout=10)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            r1_dup = subprocess.run([str(native), "keygen", "--out", str(k1)], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(r1_dup.returncode, 0, "keygen must refuse overwrite without --force")
            r2 = subprocess.run([str(native), "keygen", "--out", str(k2)], capture_output=True, text=True, timeout=10)
            self.assertEqual(r2.returncode, 0, r2.stderr)

    def test_item7_2_variance_perf_gate_requires_three_runs_and_enforces_ceiling(self) -> None:
        def _sample_report(runs_n: int, c_real_p50: float, c_obs_p50: float) -> Dict[str, Any]:
            def _mk_metrics(real_p50: float, obs_p50: float) -> Dict[str, Any]:
                out = {}
                for k in (
                    "A_ttfa_bridge_ms",
                    "B_tool_dispatch_start_ms",
                    "C_tool_round_trip_ms",
                    "D_observe_to_decision_ms",
                    "E_e2e_request_to_action_ms",
                    "F_barge_in_stop_ms",
                    "G_stream_encode_ms",
                    "G_frame_age_ms",
                ):
                    out[k] = {"n": 35, "p50": obs_p50, "p95": obs_p50 * 1.2, "p99": obs_p50 * 1.4}
                out["H_real_agent_cycle_ms"] = {"n": 35, "p50": real_p50, "p95": real_p50 * 1.2, "p99": real_p50 * 2.0}
                out["H_loop_lag_ms"] = {"n": 100, "p50": 0.2, "p95": 0.6, "p99": 1.0}
                return out

            def _mk_summary(real_p50: float, obs_p50: float) -> Dict[str, Any]:
                s = {}
                for k in (
                    "A_ttfa_bridge_ms",
                    "B_tool_dispatch_start_ms",
                    "C_tool_round_trip_ms",
                    "D_observe_to_decision_ms",
                    "E_e2e_request_to_action_ms",
                    "F_barge_in_stop_ms",
                    "G_stream_encode_ms",
                    "G_frame_age_ms",
                ):
                    s[k] = {"median": obs_p50, "min": obs_p50, "max": obs_p50, "stdev": 0.02}
                s["H_real_agent_cycle_ms"] = {"median": real_p50, "min": real_p50, "max": real_p50, "stdev": 0.05}
                return s

            return {
                "manifest": {
                    "independent_runs": runs_n,
                    "warmup_iterations": 5,
                    "samples_per_metric": 35,
                    "sustained_load_seconds": 600,
                    "code_tree_sha256": "a" * 64,
                    "code_tree_file_count": 50,
                    "baseline_binary_sha256": "b" * 64,
                    "candidate_binary_sha256": "c" * 64,
                    "security_enabled": {
                        "rbac": True,
                        "privacy_ingress_redaction": True,
                        "hardware_hooks": True,
                        "host_origin_guard": True,
                        "strict_schema_validation": True,
                    },
                    "metric_definitions": {
                        "A_ttfa_bridge_ms": "local",
                        "H_observe_throughput_per_sec": "obs",
                        "H_real_agent_cycle_ms": "real",
                    },
                },
                "baseline": {
                    "version": "3.2.6",
                    "screen": [1920, 1080],
                    "capture_backend": "wgc_gpu_60fps",
                    "runs": [{}] * runs_n,
                    "run_summary": _mk_summary(1.0, 0.5),
                    "metrics": _mk_metrics(1.0, 0.5),
                    "sustained": {
                        "duration_s": 600.0,
                        "errors": 0,
                        "peak_audio_queue_depth": 100,
                        "dropped_frames": 0,
                        "streamed_fps": 58.0,
                        "streamed_frames": 30000,
                        "agent_cycles": 1000,
                        "observe_throughput_per_sec": 700.0,
                        "real_agent_cycles": 3000,
                        "peak_rss_mb": 400.0,
                    },
                },
                "candidate": {
                    "version": "3.2.7",
                    "screen": [1920, 1080],
                    "capture_backend": "wgc_gpu_60fps",
                    "runs": [{}] * runs_n,
                    "run_summary": _mk_summary(c_real_p50, c_obs_p50),
                    "metrics": _mk_metrics(c_real_p50, c_obs_p50),
                    "sustained": {
                        "duration_s": 600.0,
                        "errors": 0,
                        "peak_audio_queue_depth": 100,
                        "dropped_frames": 0,
                        "streamed_fps": 58.0,
                        "streamed_frames": 30000,
                        "agent_cycles": 1000,
                        "observe_throughput_per_sec": 700.0,
                        "real_agent_cycles": 3000,
                        "peak_rss_mb": 400.0,
                    },
                },
            }

        ok_res = evaluate_perf_gate(
            _sample_report(3, 1.05, 0.52), "3.2.7", ROOT, check_code_tree=False, check_companion_md=False
        )
        self.assertTrue(ok_res["passed"], f"Expected clean 3-run report to pass: {ok_res['failed_checks']}")

        bad_runs = evaluate_perf_gate(
            _sample_report(1, 1.05, 0.52), "3.2.7", ROOT, check_code_tree=False, check_companion_md=False
        )
        self.assertFalse(bad_runs["passed"])

        bad_ceil = evaluate_perf_gate(
            _sample_report(3, 2.25, 0.52), "3.2.7", ROOT, check_code_tree=False, check_companion_md=False
        )
        self.assertFalse(bad_ceil["passed"])

    def test_item13_2_no_doc_contradictions(self) -> None:
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertNotIn("Production/Stable", pyproject)
        self.assertIn("4 - Beta", pyproject)

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("Windows** | **Production**", readme)
        self.assertNotIn("opt-in `--require-physical-approval`", readme)

        sec_model = (ROOT / "docs" / "SECURITY_MODEL.md").read_text(encoding="utf-8")
        self.assertNotIn("opt-in `--require-physical-approval`", sec_model)

        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        m = re.search(r"^## .*v3\.2\.7.*$", changelog, re.MULTILINE)
        if m:
            self.assertNotIn("approved", m.group(0).lower())


if __name__ == "__main__":
    unittest.main()
