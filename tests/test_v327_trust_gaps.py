"""End-to-end verification tests for MachDive v3.2.7 ("First Baseline") trust-gap fixes."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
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


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_session(port: int, pid: int, timeout: float = 10.0, home_dir: Path | None = None) -> Dict[str, Any]:
    sp = (home_dir / ".machdive" / "session.json") if home_dir is not None else session_file_path()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if sp.is_file():
            try:
                data = json.loads(sp.read_text(encoding="utf-8"))
                if data.get("port") == port and data.get("pid") == pid:
                    return data
            except Exception:
                pass
        time.sleep(0.05)
    raise RuntimeError(f"Daemon pid={pid} did not publish session.json on port {port}")


def _stop_daemon(proc: subprocess.Popen[bytes], port: int, adm_tok: str) -> None:
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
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
        proc.wait(timeout=4.0)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()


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

            k1_key, k1_pub = Path(f"{k1}.key"), Path(f"{k1}.pub")
            k2_key, k2_pub = Path(f"{k2}.key"), Path(f"{k2}.pub")
            if not k1_key.is_file():
                k1_key, k1_pub = k1, Path(f"{k1}.pub")
            if not k2_key.is_file():
                k2_key, k2_pub = k2, Path(f"{k2}.pub")

            def _run_daemon_step(key_path: Path, prev_key: Path | None, idem_key: str) -> None:
                port = _free_port()
                cmd = [
                    str(native),
                    "daemon",
                    "--port",
                    str(port),
                    "--fps",
                    "15",
                    "--idle-stop-secs",
                    "0",
                    "--audit-log",
                    str(wal),
                    "--strict-audit",
                    "--audit-signing-key",
                    str(key_path),
                ]
                if prev_key is not None:
                    cmd.extend(["--audit-prev-signing-key", str(prev_key)])
                proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
                try:
                    sess = _wait_for_session(port, proc.pid, home_dir=Path(td))
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                    body = json.dumps({"action": "clear", "idempotency_key": idem_key}).encode("utf-8")
                    conn.request(
                        "POST",
                        "/hud",
                        body=body,
                        headers={
                            "Authorization": f"Bearer {sess['tokens']['operator']}",
                            "Content-Type": "application/json",
                        },
                    )
                    resp = conn.getresponse()
                    raw = resp.read()
                    conn.close()
                    self.assertEqual(resp.status, 200, f"/hud failed: {resp.status} {raw!r}")
                finally:
                    _stop_daemon(proc, port, env["MACHDIVE_ADMIN_TOKEN"])

            # 3) Run daemon with k1, restart with k1, then rotate to k2 countersigned by k1.
            _run_daemon_step(k1_key, None, "item10-r1")
            _run_daemon_step(k1_key, None, "item10-r2")
            _run_daemon_step(k2_key, k1_key, "item10-r3")

            ver_ok = subprocess.run(
                [str(native), "verify-audit", str(wal), "--pubkey", str(k2_pub)],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
            )
            self.assertEqual(ver_ok.returncode, 0, f"verify-audit failed: {ver_ok.stdout} {ver_ok.stderr}")

            # 4) Remove the k2 key_announce entry and confirm verify-audit rejects the broken chain.
            lines = wal.read_text(encoding="utf-8").splitlines()
            k2_pub_hex = k2_pub.read_text(encoding="utf-8").strip().lower()
            filtered = [ln for ln in lines if not ("key_announce" in ln and k2_pub_hex[:16] in ln.lower())]
            self.assertLess(len(filtered), len(lines), "expected k2 key_announce entry in WAL")
            tampered = Path(td) / "wal" / "audit-tampered.jsonl"
            tampered.write_text("\n".join(filtered) + "\n", encoding="utf-8")
            ver_bad = subprocess.run(
                [str(native), "verify-audit", str(tampered), "--pubkey", str(k2_pub)],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
            )
            self.assertNotEqual(ver_bad.returncode, 0, "verify-audit must fail when k2 key_announce is missing")

    def test_h3_live_persisted_executing_marker_returns_409_until_reconciled(self) -> None:
        native = _find_native_bin()
        if native is None:
            self.skipTest("No native machdive binary built")
        port = _free_port()
        with tempfile.TemporaryDirectory() as td:
            old_home = os.environ.get("USERPROFILE")
            old_home_u = os.environ.get("HOME")
            os.environ["USERPROFILE"] = td
            os.environ["HOME"] = td
            adm_tok = secrets.token_hex(32)
            env = os.environ.copy()
            env["MACHDIVE_ADMIN_TOKEN"] = adm_tok
            try:
                sp_dir = Path(td) / ".machdive"
                sp_dir.mkdir(parents=True, exist_ok=True)
                now_ms = int(time.time() * 1000)
                key_hash = hashlib.sha256(b"live-crash-key").hexdigest()
                marker = {
                    "role_scope": "operator",
                    "key_hash": key_hash,
                    "payload_hash": "deadbeef",
                    "state": "executing",
                    "tx_id": "tx-live-crash-1",
                    "created_epoch": 1,
                    "timestamp_ms": now_ms,
                    "expires_at_ms": now_ms + 86_400_000,
                }
                (sp_dir / f"idempotency-{port}.jsonl").write_text(
                    json.dumps(marker) + "\n", encoding="utf-8"
                )
                proc = subprocess.Popen(
                    [str(native), "daemon", "--port", str(port), "--fps", "15", "--idle-stop-secs", "0"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=env,
                )
                try:
                    sess = _wait_for_session(port, proc.pid, home_dir=Path(td))
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                    act_body = json.dumps(
                        {"steps": [{"op": "hud_clear"}], "idempotency_key": "live-crash-key"}
                    ).encode("utf-8")
                    conn.request(
                        "POST",
                        "/act",
                        body=act_body,
                        headers={
                            "Authorization": f"Bearer {sess['tokens']['operator']}",
                            "Content-Type": "application/json",
                        },
                    )
                    resp = conn.getresponse()
                    raw = resp.read().decode("utf-8", errors="replace")
                    conn.close()
                    self.assertEqual(resp.status, 409, f"Expected 409 outcome_unknown, got {resp.status}: {raw}")
                    self.assertIn("outcome_unknown", raw.lower())

                    conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                    rec_body = json.dumps(
                        {"tx_id": "tx-live-crash-1", "confirmed_outcome": "confirmed_committed"}
                    ).encode("utf-8")
                    conn2.request(
                        "POST",
                        "/audit/reconcile",
                        body=rec_body,
                        headers={
                            "Authorization": f"Bearer {adm_tok}",
                            "Content-Type": "application/json",
                        },
                    )
                    resp2 = conn2.getresponse()
                    raw2 = resp2.read().decode("utf-8", errors="replace")
                    conn2.close()
                    self.assertEqual(resp2.status, 200, f"Expected 200 reconcile, got {resp2.status}: {raw2}")
                finally:
                    _stop_daemon(proc, port, adm_tok)
            finally:
                if old_home is None:
                    os.environ.pop("USERPROFILE", None)
                else:
                    os.environ["USERPROFILE"] = old_home
                if old_home_u is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = old_home_u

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
            self.assertIn("Internal review only; no independent external audit.", changelog)


if __name__ == "__main__":
    unittest.main()
