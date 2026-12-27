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


if __name__ == "__main__":
    unittest.main()
