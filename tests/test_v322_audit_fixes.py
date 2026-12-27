"""Live daemon integration tests for MachDive v3.2.2 audit fixes (F-02, F-05, F-07, F-12, F-13, F-15)."""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import os
import secrets
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from machdive import MachDiveClient  # noqa: E402
from machdive.client import find_native_binary, session_file_path  # noqa: E402


class TestV322AuditFixes(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.native = find_native_binary()
        if not cls.native:
            raise unittest.SkipTest("Native release binary required for v3.2.2 live audit tests")
        cls.port = 17452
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

    def test_f02_concurrent_session_refresh_never_locks_out(self) -> None:
        sp = session_file_path()
        orig_sess = json.loads(sp.read_text(encoding="utf-8"))
        ref_tok = orig_sess["refresh_token"]

        def do_refresh() -> tuple[int, dict]:
            import http.client

            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            conn.request(
                "POST",
                "/session/refresh",
                body=json.dumps({"refresh_token": ref_tok}),
                headers={"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", "replace")
            conn.close()
            return resp.status, json.loads(raw)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(lambda _: do_refresh(), range(8)))

        ok_res = [r for r in results if r[0] == 200]
        self.assertEqual(len(ok_res), 1, f"Exactly one concurrent refresh should win: {results}")
        winner = ok_res[0][1]
        disk_sess = json.loads(sp.read_text(encoding="utf-8"))
        self.assertEqual(disk_sess["refresh_token"], winner["refresh_token"])
        self.assertEqual(disk_sess["tokens"]["operator"], winner["operator_token"])

        # Update shared clients (including _explicit_token) to the newly persisted tokens
        self.op._explicit_token = winner["operator_token"]
        self.op._token = winner["operator_token"]
        self.obs._explicit_token = winner["observer_token"]
        self.obs._token = winner["observer_token"]
        self.assertTrue(self.op.status()["ok"])

    def test_f05_f12_ws_live_v2_protocol_and_control_rejection(self) -> None:
        import websockets

        url = self.obs.ws_live_url(frames=True, fps=15, mode="stream")
        headers = self.obs.ws_auth_headers()

        async def _run() -> None:
            # 1. Telemetry carries protocol_version=2, frame_available, frame_missing_reason + ping/pong + set_fps
            async with websockets.connect(url, additional_headers=headers, max_size=8 * 1024 * 1024) as ws:
                tel = None
                for _ in range(5):
                    m = await asyncio.wait_for(ws.recv(), timeout=2.0)
                    if isinstance(m, str):
                        d = json.loads(m)
                        if d.get("type") == "telemetry":
                            tel = d
                            break
                self.assertIsNotNone(tel)
                assert tel is not None
                self.assertEqual(tel.get("protocol_version"), 2)
                self.assertIn("stream_seq", tel)
                self.assertIn("frame_available", tel)
                self.assertIn("frame_missing_reason", tel)

                await ws.send(json.dumps({"type": "ping", "id": "p1"}))
                pong = None
                for _ in range(8):
                    m = await asyncio.wait_for(ws.recv(), timeout=2.0)
                    if isinstance(m, str):
                        d = json.loads(m)
                        if d.get("type") == "pong":
                            pong = d
                            break
                self.assertIsNotNone(pong)
                assert pong is not None
                self.assertEqual(pong.get("id"), "p1")

                await ws.send(json.dumps({"type": "set_fps", "fps": 10}))
                ack = None
                for _ in range(8):
                    m = await asyncio.wait_for(ws.recv(), timeout=2.0)
                    if isinstance(m, str):
                        d = json.loads(m)
                        if d.get("type") == "fps_updated":
                            ack = d
                            break
                self.assertIsNotNone(ack)
                assert ack is not None
                self.assertEqual(ack.get("fps"), 10)

            # 2. Malformed JSON -> protocol_error + close 1003
            async with websockets.connect(url, additional_headers=headers, max_size=8 * 1024 * 1024) as ws:
                await ws.send("{bad json")
                got_err = False
                try:
                    for _ in range(10):
                        m = await asyncio.wait_for(ws.recv(), timeout=2.0)
                        if isinstance(m, str) and json.loads(m).get("type") == "protocol_error":
                            got_err = True
                            break
                except websockets.ConnectionClosed:
                    pass
                self.assertTrue(got_err)

            # 3. Unauthorized control message -> protocol_error + close 1008 + audit event
            async with websockets.connect(url, additional_headers=headers, max_size=8 * 1024 * 1024) as ws:
                await ws.send(json.dumps({"type": "set_blocklist", "blocklist": []}))
                got_code = None
                try:
                    for _ in range(10):
                        m = await asyncio.wait_for(ws.recv(), timeout=2.0)
                        if isinstance(m, str):
                            d = json.loads(m)
                            if d.get("type") == "protocol_error":
                                got_code = d.get("code")
                                break
                except websockets.ConnectionClosed:
                    pass
                self.assertEqual(got_code, "unauthorized_control_message")

            # 4. Binary inbound message -> rejected
            async with websockets.connect(url, additional_headers=headers, max_size=8 * 1024 * 1024) as ws:
                await ws.send(b"\x00\x01\x02")
                got_code = None
                try:
                    for _ in range(10):
                        m = await asyncio.wait_for(ws.recv(), timeout=2.0)
                        if isinstance(m, str):
                            d = json.loads(m)
                            if d.get("type") == "protocol_error":
                                got_code = d.get("code")
                                break
                except websockets.ConnectionClosed:
                    pass
                self.assertEqual(got_code, "unsupported_binary_message")

        asyncio.run(_run())
        audit_entries = self.obs.audit(since_id=0, limit=100)["entries"]
        self.assertTrue(any(e.get("outcome") == "ws_live_control_rejected" for e in audit_entries))

    def test_f07_f13_idempotency_replay_and_tx_status(self) -> None:
        key = f"idem_live_{secrets.token_hex(6)}"
        first = self.op.act([{"op": "sleep", "ms": 2}], idempotency_key=key)
        self.assertTrue(first["ok"])
        self.assertFalse(first["idempotent_replay"])
        self.assertTrue(first["action_executed"])
        tx_id = first["tx_id"]
        self.assertTrue(tx_id)

        # Replay 5 times serially -> exact same tx_id, idempotent_replay=True
        for _ in range(5):
            rep = self.op.act([{"op": "sleep", "ms": 2}], idempotency_key=key)
            self.assertTrue(rep["ok"])
            self.assertTrue(rep["idempotent_replay"])
            self.assertEqual(rep["tx_id"], tx_id)

        # Concurrent replay of voice tool call
        vkey = f"vtool_live_{secrets.token_hex(6)}"
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            futs = [
                ex.submit(self.op.voice_tool_call, "machdive_hud", {"action": "status"}, vkey, vkey)
                for _ in range(6)
            ]
            vresults = [f.result() for f in futs]
        self.assertTrue(all(r["ok"] for r in vresults))
        self.assertGreaterEqual(sum(1 for r in vresults if r["result"].get("idempotent_replay")), 5)

        st = self.op.tx_status(tx_id=tx_id)
        self.assertTrue(st["ok"])
        self.assertEqual(st["transaction"]["tx_id"], tx_id)
        self.assertTrue(st["transaction"]["action_executed"])
        with self.assertRaises(Exception) as ctx:
            self.obs.tx_status(tx_id=tx_id)
        self.assertIn("403", str(ctx.exception))

    def test_f15_voice_health_endpoint_surfaces_in_voice_status(self) -> None:
        self.op.report_voice_health({"provider": "test_bridge", "degraded": False, "tools": {"failed": 0}})
        vs = self.obs.voice_status()
        self.assertTrue(vs["ok"])
        self.assertEqual(vs["bridge_health"]["provider"], "test_bridge")
        self.assertFalse(vs["bridge_health"]["degraded"])


if __name__ == "__main__":
    unittest.main()
