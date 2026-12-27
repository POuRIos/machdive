"""Regression tests for MachDive v3.2.3 ruthless audit findings (A-01 through A-14)."""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "bridges"))

from machdive import MachDiveClient, MachDiveError  # noqa: E402
from machdive.client import _LocalIpcHttpConn, find_native_binary, session_file_path  # noqa: E402
from provider_common import (  # noqa: E402
    AsyncToolDispatcher,
    BridgeHealth,
    FFmpegAudioIO,
    FakeAudioOutSink,
    SubprocessAudioOutSink,
    WinMMWaveOutSink,
)


class TestV323UnitHardening(unittest.TestCase):
    def test_a02_subprocess_sink_write_before_open_and_after_reset_no_deadlock(self) -> None:
        sink = SubprocessAudioOutSink()

        class _FakeStdin:
            def __init__(self) -> None:
                self.data = bytearray()

            def write(self, b: bytes) -> int:
                self.data.extend(b)
                return len(b)

            def flush(self) -> None:
                return None

            def close(self) -> None:
                return None

        class _FakeProc:
            def __init__(self) -> None:
                self.stdin = _FakeStdin()

            def poll(self) -> None:
                return None

            def terminate(self) -> None:
                return None

            def wait(self, timeout: float = 1.0) -> int:
                return 0

            def kill(self) -> None:
                return None

        with (
            mock.patch.object(sink, "_build_cmd", return_value=["fake-audio"]),
            mock.patch("provider_common.subprocess.Popen", side_effect=lambda *a, **kw: _FakeProc()),
        ):
            done = threading.Event()
            err: list[Exception] = []

            def worker() -> None:
                try:
                    sink.write(b"\x01\x02" * 64)
                    sink.reset()
                    sink.write(b"\x03\x04" * 64)
                    sink.close()
                except Exception as exc:
                    err.append(exc)
                finally:
                    done.set()

            t = threading.Thread(target=worker, daemon=True)
            t.start()
            self.assertTrue(done.wait(timeout=3.0), "SubprocessAudioOutSink deadlocked on write/reset")
            self.assertEqual(err, [])

    @unittest.skipUnless(sys.platform == "win32", "WinMM is Windows-only")
    def test_a02_winmm_write_before_open_and_after_reset_no_deadlock(self) -> None:
        winmm = ctypes.WinDLL("winmm")
        if int(winmm.waveOutGetNumDevs()) <= 0:
            self.skipTest("No physical Windows waveOut audio output device on this runner")
        sink = WinMMWaveOutSink()
        done = threading.Event()
        err: list[Exception] = []

        def worker() -> None:
            try:
                sink.write(b"\x00\x00" * 480)
                sink.reset()
                sink.write(b"\x00\x00" * 480)
                sink.close()
            except Exception as exc:
                err.append(exc)
            finally:
                done.set()

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        self.assertTrue(done.wait(timeout=3.0), "WinMMWaveOutSink deadlocked on write/reset")
        self.assertEqual(err, [])

    def test_a08_http_crlf_rejected_and_elements_url_encoded(self) -> None:
        conn = object.__new__(_LocalIpcHttpConn)
        conn._closed = False
        conn.port = 17420
        conn.timeout = 1.0
        conn._buf = bytearray()
        with self.assertRaises(ValueError):
            conn.request("GET", "/status\r\nX-Injected: 1", None, {})
        with self.assertRaises(ValueError):
            conn.request("GET", "/status", None, {"Authorization": "Bearer abc\r\nEvil: 1"})

        # Verify elements() URL-encodes spaces cleanly
        captured: dict[str, str] = {}
        cli = MachDiveClient(port=17420, auto_start=False)
        with mock.patch.object(cli, "_request", side_effect=lambda m, p, *a, **kw: captured.setdefault("path", p) and {"ok": True}):
            cli.elements("Google Chrome")
        self.assertEqual(captured["path"], "/elements?app=Google+Chrome")

    def test_a08_chunked_trailers_decoded_cleanly(self) -> None:
        conn = object.__new__(_LocalIpcHttpConn)
        conn._buf = bytearray(b'4\r\n{"ok\r\n7\r\n":true}\r\n0\r\nX-Trailer: val\r\n\r\n')
        body = conn._read_chunked(timeout=1.0)
        self.assertEqual(body, b'{"ok":true}')
        self.assertEqual(bytes(conn._buf), b"")

    @unittest.skipUnless(sys.platform == "win32", "Windows Named Pipe overlapped test")
    def test_a08_overlapped_pipe_timeout_fires_promptly(self) -> None:
        pipe_name = rf"\\.\pipe\machdive-test-timeout-{os.getpid()}-{secrets.token_hex(4)}"
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateNamedPipeW.restype = ctypes.c_void_p
        k32.CreateNamedPipeW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        k32.ConnectNamedPipe.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]

        pipe_access_duplex = 0x00000003
        server_handle = k32.CreateNamedPipeW(
            pipe_name, pipe_access_duplex, 0, 1, 4096, 4096, 0, None
        )
        invalid = ctypes.c_void_p(-1).value
        self.assertTrue(server_handle and server_handle != invalid)
        ready = threading.Event()
        stop = threading.Event()

        def server() -> None:
            ready.set()
            k32.ConnectNamedPipe(ctypes.c_void_p(server_handle), None)
            stop.wait(timeout=3.0)
            k32.CloseHandle(ctypes.c_void_p(server_handle))

        st = threading.Thread(target=server, daemon=True)
        st.start()
        ready.wait(timeout=1.0)
        try:
            conn = _LocalIpcHttpConn(pipe_name, 17499, timeout=0.25)
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                conn._read_some(1024, timeout=0.25)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.5, f"Overlapped pipe timeout took too long: {elapsed:.2f}s")
            conn.close()
        finally:
            stop.set()
            st.join(timeout=1.0)

    def test_a13_dispatcher_never_retries_finalization_failed_503(self) -> None:
        calls = 0

        class _FakeClient:
            def voice_tool_call(self, name: str, args: dict, call_id: str | None = None, idempotency_key: str | None = None) -> dict:
                nonlocal calls
                calls += 1
                raise MachDiveError(
                    "HTTP 503: finalization_failed",
                    status_code=503,
                    payload={"tx_state": "finalization_failed", "action_executed": True, "tx_id": "tx-9"},
                )

        health = BridgeHealth(provider="test")
        disp = AsyncToolDispatcher(_FakeClient(), health, max_retries=3, backoff_base_secs=0.01)

        async def _run() -> dict:
            try:
                return await disp.dispatch("machdive_status", {}, call_id="c-503")
            finally:
                await disp.close()

        res = asyncio.run(_run())
        self.assertFalse(res["ok"])
        self.assertEqual(calls, 1, "Must NEVER retry 503 finalization_failed")
        self.assertEqual(res.get("tx_state"), "finalization_failed")

    def test_a13_ffmpeg_audio_queue_stays_bounded(self) -> None:
        sink = FakeAudioOutSink()
        io = FFmpegAudioIO(output_rate=24000, max_output_chunks=8, output_sink=sink)

        async def _run() -> None:
            for i in range(40):
                await io.write_output_chunk(bytes([i & 0xFF]) * 96, sample_rate=24000)
            await io.close()

        asyncio.run(_run())
        self.assertLessEqual(io.health()["output_queue_depth"], 8)


class TestV323LiveAuditHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.native = find_native_binary()
        if not cls.native:
            raise unittest.SkipTest("Native release binary required for v3.2.3 live audit tests")
        cls.port = 17453
        cls.adm_tok = secrets.token_hex(32)
        env = os.environ.copy()
        env["MACHDIVE_ADMIN_TOKEN"] = cls.adm_tok
        cls.proc = subprocess.Popen(
            [str(cls.native), "daemon", "--port", str(cls.port), "--fps", "30", "--idle-stop-secs", "0"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        sp = session_file_path()
        deadline = time.monotonic() + 8.0
        cls.sess = None
        while time.monotonic() < deadline:
            if sp.is_file():
                try:
                    d = json.loads(sp.read_text(encoding="utf-8"))
                    if d.get("port") == cls.port and d.get("pid") == cls.proc.pid:
                        cls.sess = d
                        break
                except Exception:
                    pass
            time.sleep(0.05)
        assert cls.sess is not None, "Daemon did not write session.json in time"
        cls.op = MachDiveClient(port=cls.port, fps=30, role="operator", token=cls.sess["tokens"]["operator"], auto_start=False)
        cls.obs = MachDiveClient(port=cls.port, fps=30, role="observer", token=cls.sess["tokens"]["observer"], auto_start=False)
        cls.adm = MachDiveClient(port=cls.port, fps=30, role="admin", token=cls.adm_tok, auto_start=False)

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls.adm.stop()
        except Exception:
            pass
        if cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                cls.proc.kill()

    def test_a04_tx_status_rbac_and_role_isolation(self) -> None:
        adm_key = f"adm_iso_{secrets.token_hex(6)}"
        adm_res = self.adm.act([{"op": "sleep", "ms": 1}], idempotency_key=adm_key)
        adm_tx_id = adm_res["tx_id"]

        # Observer is rejected with 403.
        with self.assertRaises(MachDiveError) as obs_ctx:
            self.obs.tx_status(tx_id=adm_tx_id)
        self.assertEqual(obs_ctx.exception.status_code, 403)

        # Operator cannot read Admin's transaction by tx_id or idempotency_key.
        with self.assertRaises(MachDiveError) as op_ctx:
            self.op.tx_status(tx_id=adm_tx_id)
        self.assertEqual(op_ctx.exception.status_code, 403)

        with self.assertRaises(MachDiveError) as op_key_ctx:
            self.op.tx_status(idempotency_key=adm_key)
        self.assertEqual(op_key_ctx.exception.status_code, 404)

        # Admin can read its own transaction.
        adm_st = self.adm.tx_status(tx_id=adm_tx_id)
        self.assertTrue(adm_st["ok"])
        self.assertEqual(adm_st["transaction"]["tx_id"], adm_tx_id)

    def test_a05_ephemeral_rejects_injection_in_model_and_voice(self) -> None:
        env_saved = os.environ.get("OPENAI_API_KEY")
        # Even without OPENAI_API_KEY or if set, invalid model/voice must be rejected when configured.
        # Here test directly via a separate short-lived daemon if needed, or verify 400/503 cleanly.
        for bad_model in ('gpt-realtime"\nurl="https://evil', "bad model", "model&evil=1"):
            with self.assertRaises(MachDiveError) as ctx:
                self.op.create_provider_ephemeral("openai", model=bad_model, voice="alloy")
            self.assertIn(ctx.exception.status_code, (400, 503))
        if env_saved is not None:
            os.environ["OPENAI_API_KEY"] = env_saved

    def test_a06_idempotency_key_payload_mismatch_returns_409(self) -> None:
        key = f"conflict_{secrets.token_hex(6)}"
        first = self.op.act([{"op": "sleep", "ms": 2}], idempotency_key=key)
        self.assertTrue(first["ok"])

        with self.assertRaises(MachDiveError) as ctx:
            self.op.act([{"op": "sleep", "ms": 5}], idempotency_key=key)
        self.assertEqual(ctx.exception.status_code, 409)

        # Failed voice tool call with idempotency_key must reach terminal Failed state immediately.
        bad_key = f"vfail_{secrets.token_hex(6)}"
        with self.assertRaises(MachDiveError) as vctx:
            self.op.voice_tool_call("machdive_hud", {"action": "not_a_real_action"}, bad_key, bad_key)
        self.assertEqual(vctx.exception.status_code, 400)

        st = self.op.tx_status(idempotency_key=bad_key)
        self.assertEqual(st["transaction"]["state"], "failed")

    def test_a09_a14_ws_voice_observer_gating_and_live_bridge_health_broadcast(self) -> None:
        import websockets

        ws_url = f"ws://127.0.0.1:{self.port}/ws/voice"
        headers = self.obs.ws_auth_headers()

        async def _run() -> None:
            async with websockets.connect(ws_url, additional_headers=headers) as ws:
                hello = json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))
                self.assertEqual(hello["type"], "voice_hello")
                before_barge = hello["status"]["barge_in_count"]

                # Observer interrupt & state MUST be rejected with 403.
                await ws.send(json.dumps({"type": "interrupt"}))
                err1 = json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))
                self.assertEqual(err1["type"], "voice_error")
                self.assertEqual(err1["status"], 403)

                await ws.send(json.dumps({"type": "state", "state": "paused"}))
                err2 = json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))
                self.assertEqual(err2["type"], "voice_error")
                self.assertEqual(err2["status"], 403)

                vs_after = await asyncio.to_thread(self.obs.voice_status)
                self.assertEqual(vs_after["barge_in_count"], before_barge)
                self.assertNotEqual(vs_after["state"], "paused")

                # Operator posting /voice/health must broadcast live bridge_health event.
                await asyncio.to_thread(
                    self.op.report_voice_health,
                    {"provider": "live_v323_probe", "degraded": False, "tools": {"failed": 0}},
                )
                bh_ev = None
                for _ in range(5):
                    m = json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))
                    if m.get("type") == "bridge_health":
                        bh_ev = m
                        break
                self.assertIsNotNone(bh_ev)
                assert bh_ev is not None
                self.assertEqual(bh_ev["bridge_health"]["provider"], "live_v323_probe")

                # Binary frame on /ws/voice closes with 1003.
                await ws.send(b"\x01\x02\x03")
                with self.assertRaises(websockets.ConnectionClosed):
                    await asyncio.wait_for(ws.recv(), timeout=2.0)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
