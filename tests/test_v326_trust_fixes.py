"""Strict TDD verification suite for MachDive v3.2.6 (Sentinel Trust) fixes:
H1: Named pipe / Unix socket squatting & server identity verification
H2: Atomic session epoch invalidation on rotate & revoke
H3: Mandatory idempotency_key, durable tombstones & safe client retries
H4: Unified keyboard target_process gate, sensitive denylist & integrity check
H5: HUD-bound per-request physical approvals enabled by default
M1: Active low-level hook liveness probe
M2: Parallel JPEG fallback & checked u16 dimensions
L1: Non-production fallback_daemon.py warning gate
L2: Regression-based perf gate & honest threat model documentation
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "python") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "python"))

from machdive.client import MachDiveClient, MachDiveError, _LocalIpcHttpConn, find_native_binary


class TestH1IpcIdentity(unittest.TestCase):
    """H1: No credentials may ever be sent to an unverified IPC or TCP server."""

    def test_client_refuses_to_derive_ipc_path_from_port_by_default(self) -> None:
        client = MachDiveClient(port=17999, auto_start=False)
        client._port = 17999
        client._ipc_path = None
        # Without insecure_ipc_name=True, client MUST NOT derive \\.\pipe\machdive-<port>.
        self.assertIsNone(client._ipc_endpoint_for_port(17999))

    def test_client_uses_nonce_ipc_path_from_session_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess_path = Path(tmp) / "session.json"
            nonce_pipe = (
                rf"\\.\pipe\machdive-17998-{secrets.token_hex(16)}"
                if os.name == "nt"
                else str(Path(tmp) / f"machdive-17998-{secrets.token_hex(16)}.sock")
            )
            sess_data = {
                "pid": os.getpid(),
                "daemon_pid": os.getpid(),
                "daemon_exe": sys.executable,
                "port": 17998,
                "session_id": "sid-test-h1",
                "token": "op-tok",
                "tokens": {"observer": "obs-tok", "operator": "op-tok"},
                "refresh_token": "ref-tok",
                "ipc_path": nonce_pipe,
            }
            sess_path.write_text(json.dumps(sess_data), encoding="utf-8")
            with mock.patch("machdive.client.session_file_path", return_value=sess_path):
                client = MachDiveClient(port=17998, auto_start=False)
                self.assertTrue(client._load_session())
                self.assertEqual(client._ipc_endpoint_for_port(17998), nonce_pipe)
                self.assertEqual(client._daemon_pid, os.getpid())
                self.assertEqual(client._session_id, "sid-test-h1")

    def test_client_rejects_mismatched_pipe_server_identity_without_sending_auth(self) -> None:
        sent_bytes: list[bytes] = []

        def fake_verify(handle: object, expected_pid: object, expected_exe: object) -> None:
            raise MachDiveError(
                "ipc_server_identity_mismatch: server pid 99999 != expected daemon_pid 12345"
            )

        client = MachDiveClient(port=17997, auto_start=False, token="secret-bearer-token")
        client._port = 17997
        client._ipc_path = r"\\.\pipe\machdive-17997-deadbeef"
        client._daemon_pid = 12345
        client._daemon_exe = r"C:\fake\machdive.exe"
        client._session_id = "sid-expected"

        with mock.patch(
            "machdive.client._LocalIpcHttpConn._connect_win_pipe"
            if os.name == "nt"
            else "machdive.client._LocalIpcHttpConn._connect_unix_sock",
            side_effect=lambda *a, **kw: fake_verify(None, 12345, r"C:\fake\machdive.exe"),
        ), mock.patch(
            "machdive.client._LocalIpcHttpConn._write_all",
            side_effect=lambda data, timeout=None: sent_bytes.append(data),
        ), mock.patch(
            "http.client.HTTPConnection.request",
            side_effect=AssertionError("Must NOT silently fall back to TCP on identity mismatch"),
        ):
            with self.assertRaises(MachDiveError) as ctx:
                client._request("GET", "/status")
            self.assertIn("ipc_server_identity_mismatch", str(ctx.exception))
            self.assertEqual(sent_bytes, [], "Bearer token must never be written on mismatch")

    def test_tcp_loopback_whoami_mismatch_refuses_to_send_auth(self) -> None:
        # Spin up a tiny rogue loopback HTTP server with wrong session_id.
        received_auth: list[str] = []
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(4)
        stop = threading.Event()

        def serve() -> None:
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                with conn:
                    data = conn.recv(4096).decode("latin-1", "replace")
                    if "authorization:" in data.lower():
                        received_auth.append(data)
                    if "GET /session/whoami" in data:
                        body = json.dumps(
                            {"ok": True, "session_id": "WRONG-SID", "daemon_pid": 999999}
                        ).encode("utf-8")
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                            + str(len(body)).encode("ascii")
                            + b"\r\nConnection: close\r\n\r\n"
                            + body
                        )
                    else:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                        )

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        try:
            client = MachDiveClient(port=port, auto_start=False, token="super-secret-token")
            client._port = port
            client._ipc_path = None
            client._ipc_disabled_port = port
            client._session_id = "EXPECTED-SID"
            client._daemon_pid = os.getpid()
            client._session_port = port
            with self.assertRaises(MachDiveError) as ctx:
                client._request("GET", "/status")
            self.assertIn("identity_mismatch", str(ctx.exception))
            self.assertEqual(
                received_auth, [], "Authorization header must never be sent on whoami mismatch"
            )
        finally:
            stop.set()
            t.join(timeout=2.0)
            srv.close()

    def test_unix_peer_cred_helper_rejects_mismatched_uid(self) -> None:
        from machdive.client import _verify_unix_peer_uid

        with self.assertRaises(MachDiveError) as ctx:
            _verify_unix_peer_uid(peer_uid=1001, expected_uid=1000)
        self.assertIn("ipc_server_identity_mismatch", str(ctx.exception))
        # Matching UID passes cleanly.
        _verify_unix_peer_uid(peer_uid=1000, expected_uid=1000)

    def test_verify_win_pipe_server_checks_pid_sid_and_exe(self) -> None:
        import ctypes
        from machdive.client import _verify_win_pipe_server

        def make_fake_k32(server_pid: int) -> mock.MagicMock:
            fk = mock.MagicMock()

            def fake_get_pid(_handle: object, out_pid_ptr: object) -> int:
                ctypes.cast(out_pid_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = server_pid
                return 1

            fk.GetNamedPipeServerProcessId.side_effect = fake_get_pid
            return fk

        # 1. Wrong server PID -> rejected.
        with self.assertRaises(MachDiveError) as ctx:
            _verify_win_pipe_server(make_fake_k32(99999), 123, os.getpid(), sys.executable)
        self.assertIn("ipc_server_identity_mismatch", str(ctx.exception))

        # 2. Wrong token SID -> rejected.
        with mock.patch(
            "machdive.client._query_process_sid_win",
            side_effect=["S-1-5-21-1000", "S-1-5-21-9999"],
        ):
            with self.assertRaises(MachDiveError) as ctx:
                _verify_win_pipe_server(make_fake_k32(os.getpid()), 123, os.getpid(), sys.executable)
            self.assertIn("ipc_server_identity_mismatch", str(ctx.exception))

        # 3. Wrong executable path -> rejected.
        with mock.patch(
            "machdive.client._query_process_sid_win",
            return_value="S-1-5-21-1000",
        ), mock.patch(
            "machdive.client._query_process_image_win",
            return_value=r"C:\rogue\evil.exe",
        ):
            with self.assertRaises(MachDiveError) as ctx:
                _verify_win_pipe_server(
                    make_fake_k32(os.getpid()), 123, os.getpid(), r"C:\good\machdive.exe"
                )
            self.assertIn("ipc_server_identity_mismatch", str(ctx.exception))

        # 4. On Windows, real SID + image path lookup for current process succeeds.
        if os.name == "nt":
            _verify_win_pipe_server(make_fake_k32(os.getpid()), 123, os.getpid(), sys.executable)


class TestH3IdempotencyAndRetry(unittest.TestCase):
    """H3: UUIDv4 idempotency keys, /tx/status check before retry, and strict schemas."""

    def test_client_generates_uuid4_idempotency_key_for_mutating_calls(self) -> None:
        captured: list[dict[str, object]] = []

        def fake_req(
            method: str,
            path: str,
            payload: dict[str, object] | None = None,
            timeout: float = 15.0,
            token_override: str | None = None,
            idempotency_key: str | None = None,
        ) -> dict[str, object]:
            captured.append({"method": method, "path": path, "payload": payload, "key": idempotency_key})
            return {"ok": True}

        client = MachDiveClient(port=17996, auto_start=False, token="tok")
        with mock.patch.object(client, "_request", side_effect=fake_req):
            client.act([{"op": "sleep", "ms": 0}])
            client.clip(seconds=1.0)
            client.safety(action="pause")
            client.request_approval([{"op": "sleep", "ms": 0}])
            client.decide_approval("req-1", approve=False)
            client.safety(action="status")

        # All mutating calls MUST supply a non-empty UUIDv4 idempotency_key.
        for rec in captured[:5]:
            p = rec["payload"]
            assert isinstance(p, dict)
            key = p.get("idempotency_key")
            self.assertIsInstance(key, str, f"missing idempotency_key for {rec['path']}")
            self.assertGreaterEqual(len(str(key)), 32)
        # Read-only safety status does NOT require an idempotency_key.
        status_rec = captured[5]
        assert isinstance(status_rec["payload"], dict)
        self.assertNotIn("idempotency_key", status_rec["payload"])

    def test_client_checks_tx_status_after_timeout_and_does_not_resend(self) -> None:
        client = MachDiveClient(port=17995, auto_start=False, token="tok")
        client._port = 17995
        post_attempts = 0
        tx_status_calls = 0

        def fake_raw_timeout(*args: object, **kwargs: object) -> dict[str, object]:
            nonlocal post_attempts
            post_attempts += 1
            if post_attempts == 1:
                raise TimeoutError("simulated post-execution timeout")
            raise AssertionError("MUST NOT resend POST after /tx/status returns committed result")

        def fake_tx_status(tx_id: str | None = None, idempotency_key: str | None = None, timeout: float = 5.0) -> dict[str, object]:
            nonlocal tx_status_calls
            tx_status_calls += 1
            return {
                "ok": True,
                "transaction": {
                    "tx_id": "act-123",
                    "state": "committed",
                    "action_executed": True,
                    "result": {"ok": True, "executed_steps": 1, "tx_id": "act-123"},
                },
            }

        with mock.patch.object(client, "tx_status", side_effect=fake_tx_status), mock.patch.object(
            client, "_raw_http_once", side_effect=fake_raw_timeout
        ):
            res = client.act([{"op": "sleep", "ms": 0}], idempotency_key="fixed-idem-key-1")
        self.assertTrue(res["ok"])
        self.assertEqual(post_attempts, 1)
        self.assertEqual(tx_status_calls, 1)

    def test_client_surfaces_outcome_unknown_without_resending(self) -> None:
        client = MachDiveClient(port=17994, auto_start=False, token="tok")
        client._port = 17994
        post_attempts = 0

        def fake_raw_reset(*args: object, **kwargs: object) -> dict[str, object]:
            nonlocal post_attempts
            post_attempts += 1
            raise ConnectionResetError("connection reset after send")

        def fake_tx_status(tx_id: str | None = None, idempotency_key: str | None = None, timeout: float = 5.0) -> dict[str, object]:
            return {
                "ok": True,
                "transaction": {
                    "tx_id": "wal-unk-9",
                    "state": "outcome_unknown",
                    "action_executed": False,
                },
            }

        with mock.patch.object(client, "tx_status", side_effect=fake_tx_status), mock.patch.object(
            client, "_raw_http_once", side_effect=fake_raw_reset
        ):
            with self.assertRaises(MachDiveError) as ctx:
                client.act([{"op": "sleep", "ms": 0}], idempotency_key="fixed-idem-key-2")
        self.assertIn("outcome_unknown", str(ctx.exception))
        self.assertEqual(post_attempts, 1)

    def test_provider_common_mutating_schemas_include_idempotency_key_and_strict(self) -> None:
        bridges_dir = str(REPO_ROOT / "bridges")
        if bridges_dir not in sys.path:
            sys.path.insert(0, bridges_dir)
        import provider_common

        by_name = {t["name"]: t for t in provider_common.VOICE_TOOL_SPECS}
        for name in ("machdive_act", "machdive_interact", "machdive_hud", "machdive_safety"):
            params = by_name[name]["parameters"]
            self.assertFalse(params.get("additionalProperties", True), f"{name} must stay strict")
            self.assertIn("idempotency_key", params["properties"], f"{name} missing idempotency_key")


class TestH4KeyboardTargetGate(unittest.TestCase):
    """H4: All keyboard ops require target_process in provider schemas."""

    def test_provider_common_requires_target_process_for_all_keyboard_ops(self) -> None:
        bridges_dir = str(REPO_ROOT / "bridges")
        if bridges_dir not in sys.path:
            sys.path.insert(0, bridges_dir)
        import provider_common

        for op in ("type", "paste", "press", "key_down", "key_up"):
            spec = provider_common.ACTION_STEP_SCHEMAS[op]
            self.assertIn("target_process", spec["required"], f"{op} must require target_process")
            self.assertIn("target_process", spec["props"], f"{op} must declare target_process")


class TestL1FallbackStatus(unittest.TestCase):
    """L1: fallback_daemon.py is explicitly non-production and requires opt-in flag."""

    def test_fallback_daemon_refuses_start_without_warning_flag(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO_ROOT / "python")
        res = subprocess.run(
            [sys.executable, "-m", "machdive.fallback_daemon", "--port", "17992"],
            env=env,
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(res.returncode, 2, f"expected exit code 2, got {res.returncode}")
        self.assertIn("no-security-guarantees", res.stderr.lower())


class TestL2PerfGateAndDocs(unittest.TestCase):
    """L2: Regression-based perf gate for v3.2.6+ and honest H1-H5 threat-model table."""

    def _make_v326_report(self, *, cand_p99_c: float = 2.0, cand_rss_mb: float = 120.0, cand_errors: int = 0) -> dict[str, object]:
        def m(p50: float, p95: float, p99: float, n: int = 30) -> dict[str, object]:
            return {"n": n, "p50": p50, "p95": p95, "p99": p99, "mean": p50}

        return {
            "manifest": {
                "warmup_iterations": 5,
                "samples_per_metric": 30,
                "sustained_load_seconds": 600,
                "code_tree_sha256": "a" * 64,
                "code_tree_file_count": 48,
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
                    "A_ttfa_bridge_ms": "local_bridge_only",
                    "H_observe_throughput_per_sec": "observe_only",
                    "H_real_agent_cycle_ms": "closed_loop",
                },
            },
            "baseline": {
                "version": "3.2.5",
                "screen": [1920, 1080],
                "capture_backend": "wgc_gpu_60fps",
                "metrics": {
                    "A_ttfa_bridge_ms": m(0.1, 0.2, 0.3),
                    "B_tool_dispatch_start_ms": m(0.05, 0.1, 0.2),
                    "C_tool_round_trip_ms": m(0.5, 0.7, 1.0),
                    "D_observe_to_decision_ms": m(4.0, 5.0, 6.0),
                    "E_e2e_request_to_action_ms": m(4.0, 5.0, 6.0),
                    "F_barge_in_stop_ms": m(0.03, 0.06, 0.1),
                    "G_stream_encode_ms": m(2.2, 3.6, 4.6),
                    "G_frame_age_ms": m(3.0, 20.0, 21.0),
                    "H_real_agent_cycle_ms": m(1.0, 1.8, 3.0),
                    "H_loop_lag_ms": m(0.15, 0.6, 1.0),
                },
                "sustained": {
                    "duration_s": 600.0,
                    "observe_throughput_per_sec": 700.0,
                    "dropped_frames": 10,
                    "streamed_fps": 58.0,
                    "streamed_frames": 34800,
                    "agent_cycles": 3900,
                    "real_agent_cycles": 3900,
                },
            },
            "candidate": {
                "version": "3.2.6",
                "screen": [1920, 1080],
                "capture_backend": "wgc_gpu_60fps",
                "metrics": {
                    "A_ttfa_bridge_ms": m(0.1, 0.2, 0.4),
                    "B_tool_dispatch_start_ms": m(0.05, 0.1, 0.25),
                    "C_tool_round_trip_ms": m(0.6, 0.9, cand_p99_c),
                    "D_observe_to_decision_ms": m(4.2, 5.2, 6.5),
                    "E_e2e_request_to_action_ms": m(4.1, 5.1, 6.5),
                    "F_barge_in_stop_ms": m(0.03, 0.06, 0.12),
                    "G_stream_encode_ms": m(2.3, 3.7, 5.0),
                    "G_frame_age_ms": m(3.5, 20.0, 22.0),
                    "H_real_agent_cycle_ms": m(1.1, 1.9, 3.5),
                    "H_loop_lag_ms": m(0.16, 0.7, 1.2),
                },
                "sustained": {
                    "duration_s": 600.0,
                    "observe_throughput_per_sec": 680.0,
                    "errors": cand_errors,
                    "peak_audio_queue_depth": 512,
                    "peak_rss_mb": cand_rss_mb,
                    "dropped_frames": 10,
                    "streamed_fps": 57.5,
                    "streamed_frames": 34500,
                    "agent_cycles": 3850,
                    "real_agent_cycles": 3850,
                },
            },
        }

    def test_verify_perf_gate_v326_uses_regression_and_absolute_budgets(self) -> None:
        scripts_dir = str(REPO_ROOT / "scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import verify_perf_gate

        ok_res = verify_perf_gate.evaluate_perf_gate(
            self._make_v326_report(),
            expected_version="3.2.6",
            repo_root=REPO_ROOT,
            check_code_tree=False,
            check_companion_md=False,
        )
        self.assertTrue(ok_res["passed"], f"expected v3.2.6 regression gate PASS, failed={ok_res['failed_checks']}")

        bad_p99 = verify_perf_gate.evaluate_perf_gate(
            self._make_v326_report(cand_p99_c=999.0),
            expected_version="3.2.6",
            repo_root=REPO_ROOT,
            check_code_tree=False,
            check_companion_md=False,
        )
        self.assertFalse(bad_p99["passed"], "expected absolute p99 breach to fail")

        bad_zero_rss = verify_perf_gate.evaluate_perf_gate(
            self._make_v326_report(cand_rss_mb=0.0),
            expected_version="3.2.6",
            repo_root=REPO_ROOT,
            check_code_tree=False,
            check_companion_md=False,
        )
        self.assertFalse(bad_zero_rss["passed"], "expected missing/zero peak_rss_mb to fail")

        bad_rss = verify_perf_gate.evaluate_perf_gate(
            self._make_v326_report(cand_rss_mb=1024.0),
            expected_version="3.2.6",
            repo_root=REPO_ROOT,
            check_code_tree=False,
            check_companion_md=False,
        )
        self.assertFalse(bad_rss["passed"], "expected peak_rss_mb > 768 to fail")

    def test_security_model_has_h1_to_h5_threat_model_table(self) -> None:
        doc = (REPO_ROOT / "docs" / "SECURITY_MODEL.md").read_text(encoding="utf-8")
        for tag in ("H1", "H2", "H3", "H4", "H5"):
            self.assertIn(tag, doc, f"docs/SECURITY_MODEL.md must document {tag}")
        self.assertIn("tamper-evident", doc.lower())
        self.assertIn("attacker stopped", doc.lower())


if __name__ == "__main__":
    unittest.main()
